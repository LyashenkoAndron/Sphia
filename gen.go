package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"flag"
	"fmt"
	"hash"
	"math/big"
	"os"
)

var (
	dhPrime, _ = new(big.Int).SetString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"+
			"FFFFFFFFFFFFFFFF", 16)
	dhGenerator = big.NewInt(2)
)

func generateRandom(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

func generateDHKeyPair() (*big.Int, *big.Int) {
	privateBytes := generateRandom(128)
	private := new(big.Int).SetBytes(privateBytes)
	public := new(big.Int).Exp(dhGenerator, private, dhPrime)
	return private, public
}

func computeHash(password string, hashType string, ni, nr, gx, gy, ci, cr, sai, idi []byte) []byte {
	var h func() hash.Hash

	switch hashType {
	case "md5":
		h = md5.New
	case "sha1":
		h = sha1.New
	default:
		fmt.Fprintf(os.Stderr, "Unsupported hash type: %s\n", hashType)
		os.Exit(1)
	}

	// SKEYID = prf(pre-shared-key, Ni | Nr)
	mac := hmac.New(h, []byte(password))
	mac.Write(ni)
	mac.Write(nr)
	skeyid := mac.Sum(nil)

	// HASH = prf(SKEYID, g_x | g_y | Ci | Cr | SAi | IDi)
	// ВАЖНО: используем g_x и g_y напрямую, не вычисляя g^xy!
	mac = hmac.New(h, skeyid)
	mac.Write(gx)
	mac.Write(gy)
	mac.Write(ci)
	mac.Write(cr)
	mac.Write(sai)
	mac.Write(idi)

	return mac.Sum(nil)
}

func main() {
	password := flag.String("p", "", "Password")
	hashType := flag.String("m", "md5", "Hash algorithm (md5 or sha1)")
	output := flag.String("o", "", "Output file (optional)")
	flag.Parse()

	if *password == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s -m <md5|sha1> -p <password> [-o file]\n", os.Args[0])
		os.Exit(1)
	}

	ni := generateRandom(32)
	nr := generateRandom(32)
	ci := generateRandom(16)
	cr := generateRandom(16)
	sai := generateRandom(16)
	idi := generateRandom(16)

	_, gx := generateDHKeyPair()
	_, gy := generateDHKeyPair()

	hashValue := computeHash(*password, *hashType, ni, nr, gx.Bytes(), gy.Bytes(), ci, cr, sai, idi)

	// Формат: Ni*Nr*g_x*g_y*Ci*Cr*SAi*IDi*HASH
	result := fmt.Sprintf("%s*%s*%s*%s*%s*%s*%s*%s*%s",
		hex.EncodeToString(ni),
		hex.EncodeToString(nr),
		hex.EncodeToString(gx.Bytes()),
		hex.EncodeToString(gy.Bytes()),
		hex.EncodeToString(ci),
		hex.EncodeToString(cr),
		hex.EncodeToString(sai),
		hex.EncodeToString(idi),
		hex.EncodeToString(hashValue))

	if *output != "" {
		err := os.WriteFile(*output, []byte(result), 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Data saved to: %s\n", *output)
	} else {
		fmt.Println(result)
	}
}
