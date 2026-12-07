package cardvault

import (
	"bytes"
	"testing"
)

func TestArchiveAuthenticatedRotation(t *testing.T) {
	old,next:=bytes.Repeat([]byte{7},32),bytes.Repeat([]byte{9},32)
	before,err:=NewKeyRing(old)
	if err!=nil{t.Fatal(err)}
	payload:=[]byte("opaque synthetic inventory")
	wire,err:=before.SealArchive(payload)
	if err!=nil||bytes.Contains(wire,payload){t.Fatal("archive not encrypted",err)}
	second,err:=before.SealArchive(payload)
	if err!=nil||bytes.Equal(wire,second){t.Fatal("archive nonce reused")}
	after,err:=NewKeyRing(next,old)
	if err!=nil{t.Fatal(err)}
	if got,err:=after.OpenArchive(wire);err!=nil||!bytes.Equal(got,payload){t.Fatal("retained key cannot open archive")}
	for _,i:=range []int{0,len(archiveMagic),archiveHeaderSize-1,len(wire)-1}{
		bad:=append([]byte(nil),wire...)
		bad[i]^=1
		if got,err:=after.OpenArchive(bad);err==nil||got!=nil{t.Fatal("tampered archive accepted")}
	}
	for _,bad:=range [][]byte{nil,wire[:len(wire)-1],append(append([]byte(nil),wire...),0)}{
		if got,err:=after.OpenArchive(bad);err==nil||got!=nil{t.Fatal("malformed archive accepted")}
	}
	retired,err:=NewKeyRing(next)
	if err!=nil{t.Fatal(err)}
	if got,err:=retired.OpenArchive(wire);err==nil||got!=nil{t.Fatal("missing archive key accepted")}
}
