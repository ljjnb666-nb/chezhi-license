package cardvault

import (
	"crypto/rand"
	"crypto/subtle"
)

// MaxArchivePayload bounds memory usage in the isolated offline tool.
const MaxArchivePayload = 32 * 1024 * 1024
const archiveMagic = "CZVAULT1"
const archiveHeaderSize = len(archiveMagic)+16+nonceSize

// SealArchive encrypts the entire inventory and all sealed records using a
// separately derived AEAD key. The header carries only version and key ID.
func (r *KeyRing) SealArchive(payload []byte) ([]byte,error) {
	if r==nil||r.active==nil||r.active.archive==nil||len(payload)==0||len(payload)>MaxArchivePayload {
		return nil,ErrInvalid
	}
	v:=r.active
	header:=make([]byte,archiveHeaderSize)
	copy(header,archiveMagic)
	copy(header[len(archiveMagic):],v.id[:])
	nonce:=header[len(archiveMagic)+16:]
	if _,err:=rand.Read(nonce);err!=nil{return nil,ErrInvalid}
	return v.archive.Seal(header,nonce,payload,header),nil
}

// OpenArchive authenticates the complete archive, including count/inventory,
// using exactly the designated retained key. Never returns partial plaintext.
func (r *KeyRing) OpenArchive(wire []byte) ([]byte,error) {
	if r==nil||len(wire)<=archiveHeaderSize+tagSize||len(wire)>archiveHeaderSize+tagSize+MaxArchivePayload||
		subtle.ConstantTimeCompare(wire[:len(archiveMagic)],[]byte(archiveMagic))!=1 {
		return nil,ErrInvalid
	}
	var id [16]byte
	copy(id[:],wire[len(archiveMagic):len(archiveMagic)+16])
	v:=r.keys[id]
	if v==nil||v.archive==nil{return nil,ErrInvalid}
	header:=wire[:archiveHeaderSize]
	b,err:=v.archive.Open(nil,header[len(archiveMagic)+16:],wire[archiveHeaderSize:],header)
	if err!=nil{return nil,ErrInvalid}
	return b,nil
}
