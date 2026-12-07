//go:build !windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestCardRecoveryArchiveFileCustody(t *testing.T){
	dir:=t.TempDir()
	path:=filepath.Join(dir,"archive")
	wire:=[]byte("encrypted fixture bytes")
	h:=sha256.Sum256(wire)
	digest:=hex.EncodeToString(h[:])
	if err:=writeRecoveryArchive(path,wire);err!=nil{t.Fatal(err)}
	if err:=writeRecoveryArchive(path,[]byte("replacement"));err==nil{t.Fatal("overwrite accepted")}
	if got,err:=readRecoveryArchive(path,digest);err!=nil||!bytes.Equal(got,wire){t.Fatal("valid private file refused",err)}
	if _,err:=readRecoveryArchive(path,hex.EncodeToString(make([]byte,32)));err==nil{t.Fatal("wrong digest accepted")}
	link:=filepath.Join(dir,"link")
	if err:=os.Symlink(path,link);err!=nil{t.Fatal(err)}
	if _,err:=readRecoveryArchive(link,digest);err==nil{t.Fatal("symlink accepted")}
	if err:=os.Chmod(path,0644);err!=nil{t.Fatal(err)}
	if _,err:=readRecoveryArchive(path,digest);err==nil{t.Fatal("public file accepted")}
}
