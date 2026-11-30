package snmp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// The user-based security model: RFC 3414 (keys, SHA-1), RFC 7860 (SHA-256) and RFC 3826 (AES-128).

type authProto struct {
	hash func() hash.Hash
	size int // of the truncated code in messages
}

var authProtos = map[string]authProto{"sha": {sha1.New, 12}, "sha256": {sha256.New, 24}}

// passwordKey stretches a password over a megabyte and binds it to one device.
func passwordKey(h func() hash.Hash, password string, engine []byte) []byte {
	d, buf, pw, n := h(), make([]byte, 64), []byte(password), 0
	for i := 0; i < 1048576/64; i++ {
		for j := range buf {
			buf[j] = pw[n%len(pw)]
			n++
		}
		d.Write(buf)
	}
	ku := d.Sum(nil)
	d = h()
	d.Write(ku)
	d.Write(engine)
	d.Write(ku)
	return d.Sum(nil)
}

func (a authProto) mac(key, msg []byte) []byte {
	m := hmac.New(a.hash, key)
	m.Write(msg)
	return m.Sum(nil)[:a.size]
}

func cfb(key []byte, boots, when uint32, salt, data []byte, encrypt bool) ([]byte, error) {
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv, boots)
	binary.BigEndian.PutUint32(iv[4:], when)
	copy(iv[8:], salt)
	out := make([]byte, len(data))
	if encrypt {
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, data)
	} else {
		cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, data)
	}
	return out, nil
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
