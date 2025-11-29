package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"flag"
	"fmt"
	"hash"
	"io/ioutil"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type IKEData struct {
	Ni   []byte
	Nr   []byte
	Gx   []byte
	Gy   []byte
	Ci   []byte
	Cr   []byte
	SAi  []byte
	IDi  []byte
	Hash []byte
}

func parseFile(filename string) (*IKEData, error) {
	content, err := ioutil.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	parts := strings.Split(strings.TrimSpace(string(content)), "*")
	if len(parts) != 9 {
		return nil, fmt.Errorf("invalid format: expected 9 fields, got %d", len(parts))
	}

	data := &IKEData{}
	data.Ni, _ = hex.DecodeString(parts[0])
	data.Nr, _ = hex.DecodeString(parts[1])
	data.Gx, _ = hex.DecodeString(parts[2])
	data.Gy, _ = hex.DecodeString(parts[3])
	data.Ci, _ = hex.DecodeString(parts[4])
	data.Cr, _ = hex.DecodeString(parts[5])
	data.SAi, _ = hex.DecodeString(parts[6])
	data.IDi, _ = hex.DecodeString(parts[7])
	data.Hash, _ = hex.DecodeString(parts[8])

	return data, nil
}

func detectHashType(hashLen int) string {
	if hashLen == 16 {
		return "md5"
	} else if hashLen == 20 {
		return "sha1"
	}
	return ""
}

func verifyPassword(password string, data *IKEData, hashType string) bool {
	var h func() hash.Hash
	if hashType == "md5" {
		h = md5.New
	} else {
		h = sha1.New
	}

	// SKEYID = prf(pre-shared-key, Ni | Nr)
	mac := hmac.New(h, []byte(password))
	mac.Write(data.Ni)
	mac.Write(data.Nr)
	skeyid := mac.Sum(nil)

	// Вариант 1: HASH = prf(SKEYID, g_x | g_y | Ci | Cr | SAi | IDi)
	mac = hmac.New(h, skeyid)
	mac.Write(data.Gx)
	mac.Write(data.Gy)
	mac.Write(data.Ci)
	mac.Write(data.Cr)
	mac.Write(data.SAi)
	mac.Write(data.IDi)

	if bytes.Equal(mac.Sum(nil), data.Hash) {
		return true
	}

	// Вариант 2: HASH = prf(SKEYID, g_y | g_x | Cr | Ci | SAi | IDi)
	mac = hmac.New(h, skeyid)
	mac.Write(data.Gy)
	mac.Write(data.Gx)
	mac.Write(data.Cr)
	mac.Write(data.Ci)
	mac.Write(data.SAi)
	mac.Write(data.IDi)

	return bytes.Equal(mac.Sum(nil), data.Hash)
}

func getCharset(m rune) string {
	switch m {
	case 'a':
		return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	case 'd':
		return "0123456789"
	case 'l':
		return "abcdefghijklmnopqrstuvwxyz"
	case 'u':
		return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	}
	return ""
}

func generatePasswords(mask string, ch chan<- string, wg *sync.WaitGroup) {
	defer wg.Done()
	defer close(ch)

	charsets := make([]string, len(mask))
	for i, m := range mask {
		charsets[i] = getCharset(m)
	}

	indices := make([]int, len(mask))
	password := make([]byte, len(mask))

	for {
		for i := range mask {
			password[i] = charsets[i][indices[i]]
		}
		ch <- string(password)

		carry := true
		for i := len(indices) - 1; i >= 0 && carry; i-- {
			indices[i]++
			if indices[i] < len(charsets[i]) {
				carry = false
			} else {
				indices[i] = 0
			}
		}
		if carry {
			break
		}
	}
}

func worker(passwords <-chan string, data *IKEData, hashType string,
	found *atomic.Bool, result chan<- string, tried *atomic.Uint64) {
	for password := range passwords {
		if found.Load() {
			for range passwords {
			}
			return
		}
		tried.Add(1)
		if verifyPassword(password, data, hashType) {
			if found.CompareAndSwap(false, true) {
				result <- password
			}
			return
		}
	}
}

func calculateTotal(mask string) uint64 {
	total := uint64(1)
	for _, m := range mask {
		total *= uint64(len(getCharset(m)))
	}
	return total
}

func main() {
	maskFlag := flag.String("m", "", "Password mask")
	flag.Parse()

	if *maskFlag == "" || flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "Usage: %s -m <mask> <file>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Example: %s -m aaadd test.txt\n", os.Args[0])
		os.Exit(1)
	}

	data, err := parseFile(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	hashType := detectHashType(len(data.Hash))
	total := calculateTotal(*maskFlag)

	fmt.Printf("Hash type: %s\n", strings.ToUpper(hashType))
	fmt.Printf("Mask: %s\n", *maskFlag)
	fmt.Printf("Total combinations: %d\n", total)
	fmt.Println("Starting...\n")

	passwords := make(chan string, 10000)
	result := make(chan string, 1)
	var found atomic.Bool
	var tried atomic.Uint64
	var wg sync.WaitGroup

	wg.Add(1)
	go generatePasswords(*maskFlag, passwords, &wg)

	numWorkers := runtime.NumCPU()
	for i := 0; i < numWorkers; i++ {
		go worker(passwords, data, hashType, &found, result, &tried)
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	done := make(chan bool)
	go func() {
		wg.Wait()
		time.Sleep(100 * time.Millisecond)
		done <- true
	}()

	start := time.Now()

	for {
		select {
		case <-ticker.C:
			count := tried.Load()
			progress := float64(count) / float64(total) * 100
			speed := float64(count) / time.Since(start).Seconds()
			fmt.Printf("\rProgress: %.2f%% | Tried: %d/%d | Speed: %.0f pwd/s   ", progress, count, total, speed)
		case pwd := <-result:
			fmt.Printf("\n\n✓ PASSWORD FOUND: %s\n", pwd)
			fmt.Printf("Attempts: %d\n", tried.Load())
			fmt.Printf("Time: %.2f sec\n", time.Since(start).Seconds())
			return
		case <-done:
			fmt.Printf("\n\n✗ Password not found\n")
			fmt.Printf("Tried: %d passwords\n", tried.Load())
			return
		}
	}
}
