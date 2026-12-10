//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const maxPairDump int64 = 512 << 20
var pairIDPattern = regexp.MustCompile("^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$")
var pairNamePattern = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_]{0,62}$")
var pairSnapshotPattern = regexp.MustCompile("^[0-9A-Fa-f]+-[0-9A-Fa-f]+-[0-9]+$")

type pairFile struct {
	Name string `json:"name"`
	Bytes int64 `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type pairManifest struct {
	Version int `json:"version"`
	ID string `json:"id"`
	Created string `json:"created_utc"`
	Database string `json:"database"`
	Files []pairFile `json:"files"`
}

func privatePairRoot(path string)bool{
	if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return false}
	var st unix.Stat_t
	return unix.Lstat(path,&st)==nil&&st.Mode&unix.S_IFMT==unix.S_IFDIR&&st.Mode&0777==0700&&st.Uid==uint32(os.Geteuid())
}
func syncPairDir(path string)error{
	d,err:=os.Open(path);if err!=nil{return err};defer d.Close()
	return d.Sync()
}
func pairDigest(path,name string,limit int64)(pairFile,error){
	f,err:=openCardRecoveryKey(filepath.Join(path,name));if err!=nil{return pairFile{},err};defer f.Close()
	info,err:=f.Stat()
	if err!=nil||!ownerRecoveryFileProtected(f,info)||info.Size()<1||info.Size()>limit{return pairFile{},errDatabase}
	h:=sha256.New()
	n,err:=io.Copy(h,io.LimitReader(f,limit+1))
	if err!=nil||n!=info.Size()||n>limit{return pairFile{},errDatabase}
	return pairFile{Name:name,Bytes:n,SHA256:hex.EncodeToString(h.Sum(nil))},nil
}
func writePairFile(path string,b []byte)error{
	f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil{return err}
	defer f.Close()
	n,err:=f.Write(b);if err!=nil||n!=len(b){return errDatabase}
	if err:=f.Sync();err!=nil{return err}
	return f.Close()
}

// Parent directory custody is required. Partial directories remain quarantined
// on every failure. Only a fully verified directory is published, without
// replacing any existing name. Unsupported renameat2/fsync is a hard HOLD.
func publishRecoveryPair(ctx context.Context,root,id,db string,makePair func(context.Context,string)([]byte,error),verifyDump func(context.Context,string)error)(string,error){
	if !privatePairRoot(root)||!pairIDPattern.MatchString(id)||!pairNamePattern.MatchString(db)||makePair==nil||verifyDump==nil{return "",errDatabase}
	target:=filepath.Join(root,id)
	if _,err:=os.Lstat(target);!os.IsNotExist(err){return "",errors.New("pair target already exists or is inaccessible")}
	var fs unix.Statfs_t
	if unix.Statfs(root,&fs)!=nil||uint64(fs.Bavail)*uint64(fs.Bsize)<uint64(1<<30){return "",errors.New("paired backup needs at least 1 GiB free")}
	work,err:=os.MkdirTemp(root,".partial-");if err!=nil{return "",err}
	if !privatePairRoot(work){return "",errDatabase}
	dumpPath:=filepath.Join(work,"database.dump")
	wire,err:=makePair(ctx,dumpPath);if err!=nil{return "",err}
	if len(wire)==0||len(wire)>maxRecoveryArchiveFile{return "",errDatabase}
	if err:=verifyDump(ctx,dumpPath);err!=nil{return "",err}
	if err:=writeRecoveryArchive(filepath.Join(work,"vault.archive"),wire);err!=nil{return "",err}
	a,err:=pairDigest(work,"database.dump",maxPairDump);if err!=nil{return "",err}
	b,err:=pairDigest(work,"vault.archive",maxRecoveryArchiveFile);if err!=nil{return "",err}
	if b.SHA256!=fmt.Sprintf("%x",sha256.Sum256(wire)){return "",errDatabase}
	created:=time.Now().UTC()
	// ID is the capture start; midnight crossings are valid for the start day.
	m:=pairManifest{Version:1,ID:id,Created:created.Format(time.RFC3339Nano),Database:db,Files:[]pairFile{a,b}}
	raw,err:=json.Marshal(m);if err!=nil{return "",err}
	if err:=writePairFile(filepath.Join(work,"manifest.json"),raw);err!=nil{return "",err}
	if err:=ctx.Err();err!=nil{return "",err}
	if err:=syncPairDir(work);err!=nil{return "",err}
	if err:=unix.Renameat2(unix.AT_FDCWD,work,unix.AT_FDCWD,target,unix.RENAME_NOREPLACE);err!=nil{return "",errors.New("paired backup publication refused")}
	if err:=syncPairDir(root);err!=nil{return "",errors.New("paired backup publication durability unknown; preserve and inspect")}
	return fmt.Sprintf("%x",sha256.Sum256(raw)),nil
}

type boundedPairWriter struct{w io.Writer;remaining int64}
func (w *boundedPairWriter)Write(b []byte)(int,error){
	if int64(len(b))>w.remaining{return 0,errors.New("paired backup size limit exceeded")}
	n,err:=w.w.Write(b);w.remaining-=int64(n);return n,err
}

type nativePairTools struct{dump,restore string;env []string;args []string}

// Use the exact reviewed loopback DSN profile. Native tools receive only
// nonsecret connection arguments and the existing protected pgpass path.
// No passwords on the command line or in child environment, no inherited PG
// service/options, and no native stdout/stderr containing database contents.
func newNativePairTools(dsn,db,dump,restore,pgpass string)(nativePairTools,error){
	u,err:=url.Parse(dsn)
	if err!=nil||u.Scheme!="postgres"||u.User==nil||u.Hostname()!="127.0.0.1"||u.Path!="/"+db||u.RawPath!=""||u.Fragment!=""||u.RawQuery!="sslmode=disable"||!pairNamePattern.MatchString(db)||!pairNamePattern.MatchString(u.User.Username()){return nativePairTools{},errDatabase}
	port,err:=strconv.Atoi(u.Port());if err!=nil||port<1||port>65535{return nativePairTools{},errDatabase}
	for _,path:=range []string{dump,restore,pgpass}{if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return nativePairTools{},errDatabase}}
	for _,path:=range []string{dump,restore}{
		info,err:=os.Stat(path);if err!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0111==0||info.Mode().Perm()&0022!=0{return nativePairTools{},errDatabase}
	}
	pf,err:=openCardRecoveryKey(pgpass);if err!=nil{return nativePairTools{},err}
	info,err:=pf.Stat();pf.Close()
	if err!=nil||!ownerRecoveryFileProtected(pf,info)||info.Size()<1||info.Size()>65536{return nativePairTools{},errDatabase}
	env:=[]string{"LC_ALL=C","PGPASSFILE="+pgpass,"PGSSLMODE=disable","PGCONNECT_TIMEOUT=3"}
	for _,key:=range []string{"PATH","HOME","TMPDIR","LD_LIBRARY_PATH","PREFIX"}{if val,ok:=os.LookupEnv(key);ok{env=append(env,key+"="+val)}}
	return nativePairTools{dump:dump,restore:restore,env:env,args:[]string{"-w","-h","127.0.0.1","-p",strconv.Itoa(port),"-U",u.User.Username(),"-d",db}},nil
}
func (n nativePairTools)dumpSnapshot(ctx context.Context,snapshot,path string)error{
	if !pairSnapshotPattern.MatchString(snapshot){return errDatabase}
	f,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if err!=nil{return err};defer f.Close()
	args:=append(append([]string{},n.args...),"--snapshot="+snapshot,"-Fc","--no-owner","--no-acl","--exclude-table-data=chezhi_card_recovery.sealed")
	cmd:=exec.CommandContext(ctx,n.dump,args...);cmd.Env=n.env;cmd.Stdout=&boundedPairWriter{w:f,remaining:maxPairDump};cmd.Stderr=io.Discard
	if err:=cmd.Run();err!=nil{return errors.New("native pg_dump failed")}
	if err:=f.Sync();err!=nil{return err}
	return f.Close()
}
func verifyPairTOC(raw []byte)error{
	seen:=map[string]int{}
	for _,line:=range strings.Split(string(raw),"\n"){
		parts:=strings.Fields(line)
		if len(parts)<7||parts[3]!="TABLE"||parts[4]!="DATA"{continue}
		key:=parts[5]+"."+parts[6];seen[key]++
	}
	if seen["chezhi_card_recovery.sealed"]!=0{return errors.New("ordinary dump contains sealed data")}
	for _,key:=range []string{"public.chezhi_cards","chezhi_card_recovery.expected","chezhi_card_recovery.policy"}{if seen[key]!=1{return errors.New("required ordinary dump inventory missing")}}
	return nil
}
func (n nativePairTools)verifyDump(ctx context.Context,path string)error{
	var toc bytes.Buffer
	cmd:=exec.CommandContext(ctx,n.restore,"--list",path);cmd.Env=n.env;cmd.Stdout=&boundedPairWriter{w:&toc,remaining:2<<20};cmd.Stderr=io.Discard
	if err:=cmd.Run();err!=nil{return errors.New("native archive listing failed")}
	if err:=verifyPairTOC(toc.Bytes());err!=nil{return err}
	cmd=exec.CommandContext(ctx,n.restore,"--exit-on-error","-f",os.DevNull,path);cmd.Env=n.env;cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
	if err:=cmd.Run();err!=nil{return errors.New("native archive full decode failed")}
	return nil
}

func cardRecoveryPairCommand(ctx context.Context,args []string)error{
	if len(args)!=7{return errors.New("usage: db-card-recovery-pair <database> <private-root> <pair-id> <absolute-pg_dump> <absolute-pg_restore> <absolute-pgpass>")}
	mode:=os.Getenv("CHEZHI_MODE")
	if !validCardRecoveryMode(mode,os.Getenv("CHEZHI_CARD_RECOVERY"))||os.Getenv("CHEZHI_DATABASE_URL_FILE")==""||os.Getenv("CHEZHI_DATABASE_URL")!=""{return errors.New("explicit recovery mode and protected database URL file required")}
	dsn,err:=configuredDatabaseURL();if err!=nil{return err}
	native,err:=newNativePairTools(dsn,args[1],args[4],args[5],args[6]);if err!=nil{return errors.New("invalid native paired backup configuration")}
	var retained []string
	if raw:=os.Getenv("CHEZHI_CARD_RECOVERY_RETAINED_FILES");raw!=""{retained=strings.Split(raw,string(os.PathListSeparator))}
	ring,err:=loadCardRecoveryKeyRing(os.Getenv("CHEZHI_CARD_RECOVERY_ACTIVE_FILE"),retained...);if err!=nil{return errors.New("invalid recovery key configuration")}
	p,err:=openPostgres(ctx,dsn);if err!=nil{return err};defer p.db.Close()
	ctx,cancel:=context.WithTimeout(ctx,4*time.Minute);defer cancel()
	digest,err:=publishRecoveryPair(ctx,args[2],args[3],args[1],func(ctx context.Context,path string)([]byte,error){
		return p.exportPairedSnapshot(ctx,args[1],mode,ring,func(ctx context.Context,snapshot string)error{return native.dumpSnapshot(ctx,snapshot,path)})
	},native.verifyDump)
	if err!=nil{return errors.New("PAIRED_BACKUP_HOLD: preserve partial artifacts; inspect local configuration and backup state")}
	fmt.Printf("PAIRED_BACKUP_CREATED manifest_sha256=%s\n",digest)
	return nil
}
