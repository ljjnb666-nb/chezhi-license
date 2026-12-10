package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"chezhi.local/licenseprototype/internal/cardvault"
)

const maxRecoveryArchiveFile = cardvault.MaxArchivePayload + 64

// Archive files are encrypted, but still require private custody. Caller
// supplies a trusted parent directory; never overwrite an existing file.
func writeRecoveryArchive(path string,wire []byte)error{
	if !filepath.IsAbs(path)||len(wire)==0||len(wire)>maxRecoveryArchiveFile{return errDatabase}
	f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil{return errors.New("cannot create new recovery archive")}
	defer f.Close()
	info,err:=f.Stat()
	if err!=nil||!ownerRecoveryFileProtected(f,info){return errors.New("archive file must be private")}
	n,err:=f.Write(wire)
	if err!=nil||n!=len(wire)||f.Sync()!=nil||f.Close()!=nil{return errors.New("archive write incomplete; preserve file for inspection")}
	return nil
}

func readRecoveryArchive(path,expected string)([]byte,error){
	want,err:=hex.DecodeString(expected)
	if !filepath.IsAbs(path)||err!=nil||len(want)!=32||hex.EncodeToString(want)!=expected{return nil,errDatabase}
	before,err:=os.Lstat(path)
	if err!=nil||!before.Mode().IsRegular()||before.Size()<1||before.Size()>maxRecoveryArchiveFile{return nil,errDatabase}
	f,err:=openCardRecoveryKey(path)
	if err!=nil{return nil,errDatabase}
	defer f.Close()
	info,err:=f.Stat()
	if err!=nil||!os.SameFile(before,info)||!ownerRecoveryFileProtected(f,info){return nil,errDatabase}
	wire,err:=io.ReadAll(io.LimitReader(f,maxRecoveryArchiveFile+1))
	if err!=nil||len(wire)==0||len(wire)>maxRecoveryArchiveFile{return nil,errDatabase}
	digest:=sha256.Sum256(wire)
	after,err:=os.Lstat(path)
	if err!=nil||!after.Mode().IsRegular()||!os.SameFile(info,after)||!ownerRecoveryFileProtected(f,after)||subtle.ConstantTimeCompare(digest[:],want)!=1{return nil,errDatabase}
	return wire,nil
}

func cardRecoveryArchiveCommand(ctx context.Context,args []string)error{
	mode:=os.Getenv("CHEZHI_MODE")
	if !validCardRecoveryMode(mode,os.Getenv("CHEZHI_CARD_RECOVERY")){
		return errors.New("recovery archive commands require explicit matching deployment and feature mode")
	}
	ctx=context.WithValue(ctx,recoveryArchiveModeKey{},mode)
	if len(args)<1{return errDatabase}
	export:=args[0]=="db-card-recovery-export"
	restore:=args[0]=="db-card-recovery-restore"
	if !(export&&len(args)==3||restore&&len(args)==4){return errors.New("use db-card-recovery-export <database> <new-absolute-archive> or db-card-recovery-restore <database> <absolute-archive> <trusted-sha256>")}
	if !filepath.IsAbs(args[2]){return errors.New("archive path must be absolute")}
	var retained []string
	if raw:=os.Getenv("CHEZHI_CARD_RECOVERY_RETAINED_FILES");raw!=""{retained=strings.Split(raw,string(os.PathListSeparator))}
	ring,err:=loadCardRecoveryKeyRing(os.Getenv("CHEZHI_CARD_RECOVERY_ACTIVE_FILE"),retained...)
	if err!=nil{return errors.New("invalid recovery key configuration")}
	dsn,err:=configuredDatabaseURL()
	if err!=nil{return err}
	p,err:=openPostgres(ctx,dsn)
	if err!=nil{return err}
	defer p.db.Close()
	if err:=p.checkSchema(ctx);err!=nil{return err}
	if export{
		wire,err:=p.exportCardRecovery(ctx,args[1],ring)
		if err!=nil{return err}
		if err:=writeRecoveryArchive(args[2],wire);err!=nil{return err}
		digest:=sha256.Sum256(wire)
		fmt.Printf("CARD_RECOVERY_ARCHIVE_EXPORTED sha256=%x\n",digest)
		return nil
	}
	wire,err:=readRecoveryArchive(args[2],args[3])
	if err!=nil{return errors.New("archive input or trusted digest invalid")}
	if err:=p.restoreCardRecovery(ctx,args[1],ring,wire);err!=nil{return err}
	fmt.Println("CARD_RECOVERY_ARCHIVE_RESTORED")
	return nil
}
