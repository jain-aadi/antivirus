package scanner

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Verdict string

const (
	verdictClean     Verdict = "CLEAN"
	verdictMalicious Verdict = "MALICIOUS"
	verdictError     Verdict = "ERROR"
)

type ScanResult struct {
	FilePath    string
	Verdict     Verdict
	FileStatus  bool
	MD5Hash     string
	SHA256Hash  string
	SHA1Hash    string
	MatchThreat string
	MatchHash   string
	Error       error
	ScanTime    time.Duration
}

type Signature struct {
	Name     string
	HashType string
	Hash     string
}

type SignatureDatabase struct {
	Signatures map[string]Signature
}

func LoadSignatures(path string) (*SignatureDatabase, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("Could not open signature database: %w", err)
	}
	defer file.Close()

	signatures := make(map[string]Signature)
	scanner := bufio.NewScanner(file)
	var lineNumber int = 1

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			lineNumber++
			continue
		}

		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("Invalid signature format on line %d", lineNumber)
		}

		signature := Signature{
			Name:     strings.TrimSpace(parts[2]),
			HashType: strings.TrimSpace(parts[0]),
			Hash:     strings.TrimSpace(parts[1]),
		}
		signatures[signature.Hash] = signature
		lineNumber++
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("Error reading signature database: %w", err)
	}

	return &SignatureDatabase{Signatures: signatures}, nil
}

func (db *SignatureDatabase) lookup(hash string) (Signature, bool) {
	signature, found := db.Signatures[hash]
	return signature, found
}

func (db *SignatureDatabase) Size() int {
	return len(db.Signatures)
}

func ScanFile(path string, db *SignatureDatabase) ScanResult {
	start := time.Now()
	result := ScanResult{
		FilePath: path,
		Verdict:  verdictClean,
	}

	sha1, sha256, md5, err := computeHashes(path)
	if err != nil {
		result.Verdict = verdictError
		result.ScanTime = time.Since(start)
		result.Error = fmt.Errorf("Failed to compute hashes: %w", err)
		return result
	}

	result.SHA1Hash = sha1
	result.SHA256Hash = sha256
	result.MD5Hash = md5

	for _, hash := range []string{sha1, sha256, md5} {
		if signature, found := db.lookup(hash); found {
			result.Verdict = verdictMalicious
			result.FileStatus = true
			result.MatchThreat = signature.Name
			result.MatchHash = hash
			break
		}
	}

	result.ScanTime = time.Since(start)
	return result
}

func computeHashes(path string) (sha1sum, sha256sum, md5sum string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return "", "", "", fmt.Errorf("Could not open file: %w", err)
	}
	defer file.Close()

	hSha1 := sha1.New()
	hSha256 := sha256.New()
	hMd5 := md5.New()

	multi := io.MultiWriter(hSha1, hSha256, hMd5)
	_, err = io.Copy(multi, file)
	if err != nil {
		return "", "", "", fmt.Errorf("Could not compute hashes: %w", err)
	}

	return hashHex(hSha1), hashHex(hSha256), hashHex(hMd5), nil
}

func hashHex(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))
}

func ScanDirectory(dirPath string, db *SignatureDatabase) []ScanResult {
	var results []ScanResult

	err := filepath.WalkDir(dirPath, func(path string, info fs.DirEntry, err error) error {
		if err != nil {
			results = append(results, ScanResult{
				FilePath: path,
				Error:    err,
				Verdict:  verdictError,
			})
			return nil
		}

		if info.IsDir() {
			return nil
		}

		result := ScanFile(path, db)
		results = append(results, result)
		return nil
	})

	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Directory walk failed: %v\n", err)
	}

	return results
}
