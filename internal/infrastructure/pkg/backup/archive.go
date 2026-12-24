// Package backup implements Argon2id + AES-256-GCM authenticated encrypted backup archives
// (.ovpnbackup) and pure-Go AWS Signature Version 4 S3-compatible uploads with zero external SDK dependencies.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	archiveMagic     = "OVPNBK01"
	headerSize       = 8 + 16 + 12 + 12 // magic(8) + salt(16) + argon2Params(12) + nonce(12) = 48
	minPassphraseLen = 12

	argon2Time    uint32 = 3
	argon2MemKiB  uint32 = 64 * 1024
	argon2Threads uint32 = 4

	maxUnpackedArchiveBytes = 256 << 20 // 256 MiB safety cap against zip/gzip bombs
)

// Manifest describes the contents and SHA-256 digests verified inside an encrypted .ovpnbackup archive.
type Manifest struct {
	FormatVersion int               `json:"FormatVersion"`
	CreatedAt     time.Time         `json:"CreatedAt"`
	DBDriver      string            `json:"DBDriver"`
	PolicyVersion uint64            `json:"PolicyVersion"`
	Files         map[string]string `json:"Files"`
}

// SealArchive packs files + manifest.json into a gzipped tar archive and seals it with Argon2id + AES-256-GCM.
func SealArchive(passphrase string, files map[string][]byte, meta Manifest) (sealed []byte, sha256Hex string, err error) {
	if len(passphrase) < minPassphraseLen {
		return nil, "", fmt.Errorf("恢复口令长度至少需要 %d 个字符", minPassphraseLen)
	}
	meta.FormatVersion = 1
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = time.Now().UTC()
	}
	meta.Files = make(map[string]string, len(files))

	names := make([]string, 0, len(files))
	for name, content := range files {
		clean := path.Clean(name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") || clean == "manifest.json" {
			return nil, "", fmt.Errorf("invalid archive entry name %q", name)
		}
		sum := sha256.Sum256(content)
		meta.Files[clean] = hex.EncodeToString(sum[:])
		names = append(names, clean)
	}
	slices.Sort(names)

	manifestBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, "", err
	}

	var plainBuf bytes.Buffer
	gz := gzip.NewWriter(&plainBuf)
	tw := tar.NewWriter(gz)
	writeEntry := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:    name,
			Mode:    0600,
			Size:    int64(len(data)),
			ModTime: meta.CreatedAt,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := writeEntry("manifest.json", manifestBytes); err != nil {
		return nil, "", err
	}
	for _, name := range names {
		if err := writeEntry(name, files[name]); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}

	var header [headerSize]byte
	copy(header[0:8], archiveMagic)
	if _, err := rand.Read(header[8:24]); err != nil {
		return nil, "", err
	}
	binary.BigEndian.PutUint32(header[24:28], argon2Time)
	binary.BigEndian.PutUint32(header[28:32], argon2MemKiB)
	binary.BigEndian.PutUint32(header[32:36], argon2Threads)
	if _, err := rand.Read(header[36:48]); err != nil {
		return nil, "", err
	}

	salt := header[8:24]
	nonce := header[36:48]
	key := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2MemKiB, uint8(argon2Threads), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	ciphertext := gcm.Seal(nil, nonce, plainBuf.Bytes(), header[:])

	out := make([]byte, 0, headerSize+len(ciphertext))
	out = append(out, header[:]...)
	out = append(out, ciphertext...)
	archiveSum := sha256.Sum256(out)
	return out, hex.EncodeToString(archiveSum[:]), nil
}

// OpenArchive decrypts an .ovpnbackup payload with passphrase and strictly verifies GCM AAD + per-file SHA-256 digests.
func OpenArchive(passphrase string, sealed []byte) (Manifest, map[string][]byte, error) {
	if len(sealed) < headerSize+16 {
		return Manifest{}, nil, errors.New("备份文件已损坏或格式无效（长度不足）")
	}
	header := sealed[:headerSize]
	if string(header[0:8]) != archiveMagic {
		return Manifest{}, nil, errors.New("备份文件头魔数不匹配（非 .ovpnbackup 归档）")
	}
	salt := header[8:24]
	tCost := binary.BigEndian.Uint32(header[24:28])
	memKiB := binary.BigEndian.Uint32(header[28:32])
	threads := binary.BigEndian.Uint32(header[32:36])
	nonce := header[36:48]
	if tCost == 0 || tCost > 10 || memKiB < 8*1024 || memKiB > 512*1024 || threads == 0 || threads > 16 {
		return Manifest{}, nil, errors.New("备份文件 KDF 参数超出安全范围")
	}

	key := argon2.IDKey([]byte(passphrase), salt, tCost, memKiB, uint8(threads), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return Manifest{}, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Manifest{}, nil, err
	}
	plain, err := gcm.Open(nil, nonce, sealed[headerSize:], header)
	if err != nil {
		return Manifest{}, nil, errors.New("备份解密失败：恢复口令错误或文件已被篡改")
	}

	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("解压备份归档失败: %w", err)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, maxUnpackedArchiveBytes+1)
	tr := tar.NewReader(limited)
	files := make(map[string][]byte)
	var manifest Manifest
	hasManifest := false
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("读取 tar 条目失败: %w", err)
		}
		clean := path.Clean(hdr.Name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") {
			return Manifest{}, nil, fmt.Errorf("非法备份路径 %q", hdr.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxUnpackedArchiveBytes-totalBytes+1))
		if err != nil {
			return Manifest{}, nil, err
		}
		totalBytes += int64(len(data))
		if totalBytes > maxUnpackedArchiveBytes {
			return Manifest{}, nil, errors.New("备份解压体积超过安全上限")
		}
		if clean == "manifest.json" {
			if err := json.Unmarshal(data, &manifest); err != nil {
				return Manifest{}, nil, fmt.Errorf("解析 manifest.json 失败: %w", err)
			}
			hasManifest = true
			continue
		}
		files[clean] = data
	}
	if !hasManifest || manifest.FormatVersion != 1 {
		return Manifest{}, nil, errors.New("备份缺少有效的 manifest.json")
	}
	if len(manifest.Files) != len(files) {
		return Manifest{}, nil, errors.New("备份文件清单数量与实际条目不一致")
	}
	for name, expectedHex := range manifest.Files {
		data, ok := files[name]
		if !ok {
			return Manifest{}, nil, fmt.Errorf("备份缺少清单中的文件 %s", name)
		}
		actual := sha256.Sum256(data)
		if hex.EncodeToString(actual[:]) != expectedHex {
			return Manifest{}, nil, fmt.Errorf("备份文件 %s SHA-256 校验失败", name)
		}
	}
	return manifest, files, nil
}
