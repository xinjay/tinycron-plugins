package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	encMagic          = "TCENC01"
	encSaltSize       = 16
	encBaseNonceSize  = 8
	encPBKDF2Iter     = 100000
	encChunkPlainSize = 64 * 1024
)

// pbkdf2SHA256 使用 Go 标准库 HMAC-SHA256 实现 RFC 2898 PBKDF2 密钥派生，避免引入额外外部依赖。
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var dk []byte
	var blockBuf [4]byte

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf.Write(blockBuf[:])
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func makeChunkNonceAndAAD(baseNonce []byte, chunkIdx uint32, isFinal byte) ([]byte, []byte) {
	nonce := make([]byte, 12)
	copy(nonce[:8], baseNonce)
	binary.BigEndian.PutUint32(nonce[8:], chunkIdx)

	aad := make([]byte, 5)
	binary.BigEndian.PutUint32(aad[:4], chunkIdx)
	aad[4] = isFinal
	return nonce, aad
}

// encryptFileStreaming 以 64KB 固定分块流式加密输入文件为 TCENC01 (AES-256-GCM) 格式，保持低内存占用。
func encryptFileStreaming(inPath, outPath, passphrase string) error {
	inFile, err := os.Open(inPath)
	if err != nil {
		return err
	}
	defer inFile.Close()

	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = outFile.Close()
		if cleanup {
			_ = os.Remove(outPath)
		}
	}()

	salt := make([]byte, encSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	baseNonce := make([]byte, encBaseNonceSize)
	if _, err := rand.Read(baseNonce); err != nil {
		return err
	}

	key := pbkdf2SHA256([]byte(passphrase), salt, encPBKDF2Iter, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	if _, err := outFile.Write([]byte(encMagic)); err != nil {
		return err
	}
	if _, err := outFile.Write(salt); err != nil {
		return err
	}
	if _, err := outFile.Write(baseNonce); err != nil {
		return err
	}

	plainBuf := make([]byte, encChunkPlainSize)
	var chunkIdx uint32
	var lenHdr [4]byte

	for {
		n, readErr := io.ReadFull(inFile, plainBuf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return readErr
		}
		isFinal := byte(0)
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			isFinal = 1
		}
		// 即使文件刚好是 0 字节，也至少写入 1 个 final 认证帧防止截断攻击
		if n > 0 || (chunkIdx == 0 && isFinal == 1) || isFinal == 1 {
			nonce, aad := makeChunkNonceAndAAD(baseNonce, chunkIdx, isFinal)
			sealed := gcm.Seal(nil, nonce, plainBuf[:n], aad)
			binary.BigEndian.PutUint32(lenHdr[:], uint32(len(sealed)))
			if _, err := outFile.Write(lenHdr[:]); err != nil {
				return err
			}
			if _, err := outFile.Write(sealed); err != nil {
				return err
			}
			chunkIdx++
		}
		if isFinal == 1 {
			break
		}
	}

	if err := outFile.Close(); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// decryptStream 验证并流式解密 TCENC01 格式备份数据。
func decryptStream(r io.Reader, w io.Writer, passphrase string) error {
	header := make([]byte, len(encMagic)+encSaltSize+encBaseNonceSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return fmt.Errorf("读取加密文件头失败: %w", err)
	}
	if string(header[:len(encMagic)]) != encMagic {
		return errors.New("无效的加密文件格式（缺少 TCENC01 魔数）")
	}
	salt := header[len(encMagic) : len(encMagic)+encSaltSize]
	baseNonce := header[len(encMagic)+encSaltSize:]

	key := pbkdf2SHA256([]byte(passphrase), salt, encPBKDF2Iter, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	maxCipherChunk := uint32(encChunkPlainSize + gcm.Overhead())
	var lenHdr [4]byte
	var chunkIdx uint32

	for {
		_, err := io.ReadFull(r, lenHdr[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("加密文件意外截断（缺少结束认证帧）")
			}
			return err
		}
		frameLen := binary.BigEndian.Uint32(lenHdr[:])
		if frameLen < uint32(gcm.Overhead()) || frameLen > maxCipherChunk {
			return fmt.Errorf("加密帧长度异常 (%d)", frameLen)
		}
		cipherBuf := make([]byte, frameLen)
		if _, err := io.ReadFull(r, cipherBuf); err != nil {
			return err
		}

		// 先尝试非末帧 AAD；若校验失败再尝试末帧 AAD (isFinal=1)
		nonce, aadMid := makeChunkNonceAndAAD(baseNonce, chunkIdx, 0)
		if plain, err := gcm.Open(nil, nonce, cipherBuf, aadMid); err == nil {
			if _, err := w.Write(plain); err != nil {
				return err
			}
			chunkIdx++
			continue
		}

		_, aadFinal := makeChunkNonceAndAAD(baseNonce, chunkIdx, 1)
		plain, err := gcm.Open(nil, nonce, cipherBuf, aadFinal)
		if err != nil {
			return errors.New("解密失败：口令错误或备份文件已损坏")
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
		// 确认后续已无多余帧（EOF）
		var extra [1]byte
		if n, _ := r.Read(extra[:]); n > 0 {
			return errors.New("结束认证帧后存在多余数据")
		}
		return nil
	}
}
