//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPairPublicationFaults(t *testing.T){
	root:=t.TempDir()
	if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
	id:="20261208T160000Z-0123456789abcdef"
	ctx:=context.Background()
	makePair:=func(_ context.Context,path string)([]byte,error){
		if err:=writePairFile(path,[]byte("synthetic ordinary dump"));err!=nil{return nil,err}
		return []byte("synthetic opaque vault"),nil
	}
	verify:=func(_ context.Context,path string)error{_,err:=os.Stat(path);return err}
	fail:=func(context.Context,string)error{return errors.New("injected decode failure")}
	if _,err:=publishRecoveryPair(ctx,root,id,"fixture",makePair,fail);err==nil{t.Fatal("failed verification published")}
	if _,err:=os.Stat(filepath.Join(root,id));!os.IsNotExist(err){t.Fatal("partial pair visible")}
	if _,err:=publishRecoveryPair(ctx,root,id,"fixture",func(ctx context.Context,path string)([]byte,error){_,_=makePair(ctx,path);return nil,errors.New("injected dump failure")},verify);err==nil{t.Fatal("failed dump published")}
	if _,err:=os.Stat(filepath.Join(root,id));!os.IsNotExist(err){t.Fatal("failed dump visible")}
	digest,err:=publishRecoveryPair(ctx,root,id,"fixture",makePair,verify);if err!=nil{t.Fatal(err)}
	raw,err:=os.ReadFile(filepath.Join(root,id,"manifest.json"));if err!=nil||digest!=fmt.Sprintf("%x",sha256.Sum256(raw)){t.Fatal("manifest digest",err)}
	var m pairManifest
	if json.Unmarshal(raw,&m)!=nil||m.ID!=id||len(m.Files)!=2{t.Fatal("invalid manifest")}
	for _,file:=range m.Files{got,err:=pairDigest(filepath.Join(root,id),file.Name,maxPairDump);if err!=nil||got!=file{t.Fatal("digest mismatch",err)}}
	if _,err:=publishRecoveryPair(ctx,root,id,"fixture",makePair,verify);err==nil{t.Fatal("overwrite allowed")}
	cancelled,cancel:=context.WithCancel(ctx);cancel()
	id2:="20261208T160001Z-0123456789abcdef"
	if _,err:=publishRecoveryPair(cancelled,root,id2,"fixture",makePair,verify);err==nil{t.Fatal("cancelled backup published")}
	if _,err:=os.Stat(filepath.Join(root,id2));!os.IsNotExist(err){t.Fatal("cancelled pair visible")}
	if err:=os.Symlink(root,filepath.Join(root,"alias"));err!=nil{t.Fatal(err)}
	if _,err:=publishRecoveryPair(ctx,filepath.Join(root,"alias"),id2,"fixture",makePair,verify);err==nil{t.Fatal("symlink root accepted")}
}
func TestPairTOCAndBounds(t *testing.T){
	valid:="1; 0 0 TABLE DATA public chezhi_cards postgres\n2; 0 0 TABLE DATA chezhi_card_recovery expected postgres\n3; 0 0 TABLE DATA chezhi_card_recovery policy postgres\n"
	if err:=verifyPairTOC([]byte(valid));err!=nil{t.Fatal(err)}
	for _,bad:=range []string{"",valid+"4; 0 0 TABLE DATA chezhi_card_recovery sealed postgres\n",valid+valid,strings.Replace(valid,"expected","other",1)}{if verifyPairTOC([]byte(bad))==nil{t.Fatal("bad TOC accepted")}}
	w:=boundedPairWriter{w:&strings.Builder{},remaining:3}
	if _,err:=w.Write([]byte("1234"));err==nil{t.Fatal("size bound ignored")}
}
