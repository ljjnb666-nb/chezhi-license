//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Verify exact canonical manifest and fixed file inventory, not just name
// existence. This is local integrity evidence, NOT a restore receipt.
func verifyDailyPair(root,id,db string)(string,error){
	if !pairIDPattern.MatchString(id){return "",errDatabase}
	dir:=filepath.Join(root,id)
	if !privatePairRoot(dir){return "",errDatabase}
	entries,err:=os.ReadDir(dir)
	if err!=nil||len(entries)!=3{return "",errDatabase}
	mf,err:=openCardRecoveryKey(filepath.Join(dir,"manifest.json"))
	if err!=nil{return "",errDatabase}
	defer mf.Close()
	info,err:=mf.Stat()
	if err!=nil||!ownerRecoveryFileProtected(mf,info)||info.Size()<1||info.Size()>8192{return "",errDatabase}
	raw,err:=io.ReadAll(io.LimitReader(mf,8193))
	if err!=nil||len(raw)>8192{return "",errDatabase}
	var m pairManifest
	if json.Unmarshal(raw,&m)!=nil||m.Version!=1||m.ID!=id||m.Database!=db||len(m.Files)!=2{return "",errDatabase}
	canonical,err:=json.Marshal(m)
	if err!=nil||!bytes.Equal(raw,canonical){return "",errDatabase}
	if _,err:=time.Parse(time.RFC3339Nano,m.Created);err!=nil{return "",errDatabase}
	for i,name:=range []string{"database.dump","vault.archive"}{
		limit:=maxPairDump
		if i==1{limit=int64(maxRecoveryArchiveFile)}
		got,err:=pairDigest(dir,name,limit)
		if err!=nil||got!=m.Files[i]{return "",errDatabase}
	}
	return fmt.Sprintf("%x",sha256.Sum256(raw)),nil
}

type dailyPairPlan struct{existing string; count int}

// Never remove, replace, or select a partial directory. A clock rollback,
// foreign file, ambiguous day or incomplete publication requires review.
// The capacity cap is a HOLD, not a license to delete unverified backups.
func planDailyPair(root string,now time.Time)(dailyPairPlan,error){
	var p dailyPairPlan
	if !privatePairRoot(root){return p,errDatabase}
	entries,err:=os.ReadDir(root);if err!=nil{return p,err}
	today:=now.UTC().Format("20060102")
	days:=map[string]bool{}
	for _,entry:=range entries{
		name:=entry.Name()
		if name==".daily.lock"{continue}
		if !pairIDPattern.MatchString(name)||!privatePairRoot(filepath.Join(root,name)){return p,errors.New("unexpected or partial paired backup; preserve and inspect")}
		stamp,err:=time.Parse("20060102T150405Z",name[:16])
		if err!=nil||stamp.After(now.Add(5*time.Minute))||name[:8]>today||days[name[:8]]{return p,errors.New("backup clock or daily inventory inconsistent")}
		days[name[:8]]=true
		p.count++
		if name[:8]==today{p.existing=name}
	}
	return p,nil
}

func runDailyPair(root,db string,now time.Time,create func(string)error)(string,error){
	if !privatePairRoot(root)||!pairNamePattern.MatchString(db){return "",errDatabase}
	fd,err:=unix.Open(filepath.Join(root,".daily.lock"),unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC,0600)
	if err!=nil{return "",err}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd,&st)!=nil||st.Mode&unix.S_IFMT!=unix.S_IFREG||st.Mode&0777!=0600||st.Uid!=uint32(os.Geteuid())||st.Nlink!=1{return "",errDatabase}
	if err:=unix.Flock(fd,unix.LOCK_EX|unix.LOCK_NB);err!=nil{return "",errors.New("paired daily backup already running")}
	plan,err:=planDailyPair(root,now)
	if err!=nil{return "",err}
	if plan.existing!=""{
		if _,err:=verifyDailyPair(root,plan.existing,db);err!=nil{return "",errors.New("existing daily pair failed integrity verification")}
		if err:=syncPairDir(root);err!=nil{return "",err}
		return "PAIRED_DAILY_ALREADY_VERIFIED",nil
	}
	if plan.count>=35{return "",errors.New("paired backup retention HOLD: operator review required before capacity is exhausted")}
	id:=now.UTC().Format("20060102T150405Z")+"-"+randomToken()[:16]
	if err:=create(id);err!=nil{return "",err}
	if _,err:=verifyDailyPair(root,id,db);err!=nil{return "",errors.New("published daily pair failed integrity verification")}
	if err:=syncPairDir(root);err!=nil{return "",err}
	if plan.count>=7{return "PAIRED_DAILY_CREATED_RETENTION_REVIEW",nil}
	return "PAIRED_DAILY_CREATED",nil
}

func cardRecoveryPairDailyCommand(ctx context.Context,args []string)error{
	if len(args)!=6||os.Getenv("CHEZHI_MODE")!="server"||os.Getenv("CHEZHI_CARD_RECOVERY")!="production"||os.Getenv("CHEZHI_DATABASE_URL_FILE")==""||os.Getenv("CHEZHI_DATABASE_URL")!=""{
		return errors.New("usage: production db-card-recovery-pair-daily <database> <private-root> <absolute-pg_dump> <absolute-pg_restore> <absolute-pgpass>")
	}
	// Validate the configuration even on an existing-day no-op.
	dsn,err:=configuredDatabaseURL();if err!=nil{return err}
	if _,err:=newNativePairTools(dsn,args[1],args[3],args[4],args[5]);err!=nil{return errors.New("invalid daily pair configuration")}
	var retained []string
	if raw:=os.Getenv("CHEZHI_CARD_RECOVERY_RETAINED_FILES");raw!=""{retained=strings.Split(raw,string(os.PathListSeparator))}
	if _,err:=loadCardRecoveryKeyRing(os.Getenv("CHEZHI_CARD_RECOVERY_ACTIVE_FILE"),retained...);err!=nil{return errors.New("invalid daily recovery key configuration")}
	result,err:=runDailyPair(args[2],args[1],time.Now(),func(id string)error{
		return cardRecoveryPairCommand(ctx,[]string{"db-card-recovery-pair",args[1],args[2],id,args[3],args[4],args[5]})
	})
	if err!=nil{return errors.New("PAIRED_DAILY_HOLD: preserve all backups; inspect configuration, clock, disk and partial artifacts")}
	fmt.Println(result+" restore_verified=false")
	return nil
}
