package store

import (
	"encoding/binary"
	"fmt"
)

// KDBX 4 header: signature (8 bytes), minor and major version (2 + 2 bytes), then fields of
// id (1 byte), size (4 bytes) and data, ended by id 0.
const (
	headerKdfParameters = 11
	variantBytes        = 0x42
)

var (
	kdfArgon2d  = "ef636ddf8c29444b91f7a9a403e30a0c"
	kdfArgon2id = "9e298b1956db4773b23dfc3ec6f0a1e6"
	kdfAES      = "c9d9f39a628a4460bf740d08c18a4fea"
)

// checkKDF rejects a database whose key derivation function the KeePass library cannot compute.
// The library treats every KDF except Argon2d as AES-KDF, so an Argon2id database would fail
// with the misleading error "wrong password". Malformed headers are left to the decoder.
func checkKDF(data []byte) error {
	if len(data) < 12 || binary.LittleEndian.Uint16(data[10:12]) != 4 {
		return nil
	}
	pos := 12
	for pos+5 <= len(data) {
		id := data[pos]
		size := int(binary.LittleEndian.Uint32(data[pos+1 : pos+5]))
		pos += 5
		if size < 0 || pos+size > len(data) {
			return nil
		}
		field := data[pos : pos+size]
		pos += size
		if id == 0 {
			return nil
		}
		if id != headerKdfParameters {
			continue
		}
		uuid, ok := variantBytesValue(field, "$UUID")
		if !ok {
			return nil
		}
		switch fmt.Sprintf("%x", uuid) {
		case kdfArgon2d, kdfAES:
			return nil
		case kdfArgon2id:
			return fmt.Errorf("the database uses Argon2id, which is not supported: change the key derivation function to Argon2d in KeePassXC (Database Settings, Security)")
		default:
			return fmt.Errorf("the database uses an unsupported key derivation function (%x)", uuid)
		}
	}
	return nil
}

// variantBytesValue finds a byte-array value in a KeePass variant dictionary.
func variantBytesValue(dict []byte, name string) ([]byte, bool) {
	if len(dict) < 2 {
		return nil, false
	}
	pos := 2 // version
	for pos < len(dict) {
		kind := dict[pos]
		pos++
		if kind == 0 {
			return nil, false
		}
		if pos+4 > len(dict) {
			return nil, false
		}
		keyLen := int(binary.LittleEndian.Uint32(dict[pos : pos+4]))
		pos += 4
		if keyLen < 0 || pos+keyLen+4 > len(dict) {
			return nil, false
		}
		key := string(dict[pos : pos+keyLen])
		pos += keyLen
		valLen := int(binary.LittleEndian.Uint32(dict[pos : pos+4]))
		pos += 4
		if valLen < 0 || pos+valLen > len(dict) {
			return nil, false
		}
		value := dict[pos : pos+valLen]
		pos += valLen
		if key == name && kind == variantBytes {
			return value, true
		}
	}
	return nil, false
}
