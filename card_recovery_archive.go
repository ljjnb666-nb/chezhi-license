package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
	"chezhi.local/licenseprototype/internal/proof"
)

// Isolated offline archive candidate. Never accepts or exports raw card keys,
// AES key files, owner passwords, sessions or signing credentials.
const recoveryArchiveMaxCards = 100000

type recoveryArchiveModeKey struct{}

type recoveryArchiveRow struct {
	ID string
	KeyID, Nonce, Ciphertext []byte
}

type recoveryArchive struct {
	Version int
	Namespace proof.Digest
	Inventory [32]byte
	CardCount int
	Rows []recoveryArchiveRow
}

func (p *postgresStore) offlineCardRecovery(ctx context.Context,name string,ring *cardvault.KeyRing,fn func(context.Context,*sql.Tx,*cardRecoveryStore)error)error {
	if p.deployment!=nil||name==""||ring==nil{return errDatabase}
	ctx,cancel:=context.WithTimeout(ctx,2*time.Minute)
	defer cancel()
	return p.runTransaction(ctx,&sql.TxOptions{},func(ctx context.Context,tx *sql.Tx)error{
		var acquired,match bool
		if err:=tx.QueryRowContext(ctx,"SELECT pg_try_advisory_xact_lock($1),current_database()=$2",deploymentLock,name).Scan(&acquired,&match);err!=nil||!acquired||!match{return errDeployment}
		if err:=verifyMigratorRole(ctx,tx);err!=nil{return err}
		mode,_:=ctx.Value(recoveryArchiveModeKey{}).(string)
		if mode=="" {mode="test"}
		if mode!="test" && mode!="server" {return errDeployment}
		binding,matched,err:=deploymentState(ctx,tx)
		if err!=nil||!matched||binding.mode!=mode{return errDeployment}
		if mode=="server" {
			version,err:=schemaVersion(ctx,tx)
			if err!=nil||version!=cardRecoveryMigrationVersion{return errDatabase}
			if err:=verifyCardRecoveryCatalog(ctx,tx);err!=nil{return err}
		}
		// Existing clients respect deploymentLock. These table locks also
		// prevent incidental SQL writes during inventory/restore.
		if err:=dbExec(ctx,tx,"LOCK TABLE public.chezhi_cards,chezhi_card_recovery.policy,chezhi_card_recovery.expected IN SHARE MODE; LOCK TABLE chezhi_card_recovery.sealed IN SHARE ROW EXCLUSIVE MODE");err!=nil{return err}
		v:=&cardRecoveryStore{vault:ring}
		var ns []byte
		if err:=tx.QueryRowContext(ctx,"SELECT namespace FROM chezhi_card_recovery.policy WHERE singleton").Scan(&ns);err!=nil||len(ns)!=len(v.namespace){return errDatabase}
		copy(v.namespace[:],ns)
		if err:=v.checkPolicy(ctx,tx);err!=nil{return err}
		return fn(ctx,tx,v)
	})
}

// Inventory includes digest-only historical cards too. An archive cannot
// restore against an earlier or later ordinary backup with a different set
// of card identities. Mutable activation state is intentionally not replaced.
func readRecoveryInventory(ctx context.Context,tx *sql.Tx,v *cardRecoveryStore)(recoveryArchive,map[string]string,error){
	out:=recoveryArchive{Version:1,Namespace:v.namespace,Rows:make([]recoveryArchiveRow,0)}
	hashes:=make(map[string]string)
	h:=sha256.New()
	h.Write([]byte("chezhi/card-vault/inventory/v1\x00"))
	rows,err:=tx.QueryContext(ctx,`SELECT c.id,c.hash,r.namespace,r.key_id,r.nonce,r.ciphertext
		FROM public.chezhi_cards c LEFT JOIN chezhi_card_recovery.sealed r ON c.id=r.card_id ORDER BY c.id COLLATE "C"`)
	if err!=nil{return out,nil,errDatabase}
	defer rows.Close()
	for rows.Next(){
		var id,hash string
		var ns,kid,nonce,encrypted []byte
		if err:=rows.Scan(&id,&hash,&ns,&kid,&nonce,&encrypted);err!=nil{return out,nil,errDatabase}
		if len(hashes)>=recoveryArchiveMaxCards{return out,nil,errors.New("card recovery archive exceeds isolated inventory limit")}
		binding,err:=recoveryContext(v.namespace,Card{ID:id,Hash:hash})
		if err!=nil||!bytes.Equal(binding.CardID[:],binding.Hash[:len(binding.CardID)]){return out,nil,errDatabase}
		hashes[id]=hash
		h.Write(binding.CardID[:])
		h.Write(binding.Hash[:])
		if ns==nil&&kid==nil&&nonce==nil&&encrypted==nil{continue}
		if !bytes.Equal(ns,v.namespace[:])||v.authenticateRecord(id,hash,kid,nonce,encrypted)!=nil{return out,nil,errDatabase}
		out.Rows=append(out.Rows,recoveryArchiveRow{ID:id,KeyID:kid,Nonce:nonce,Ciphertext:encrypted})
	}
	if rows.Err()!=nil{return out,nil,errDatabase}
	copy(out.Inventory[:],h.Sum(nil))
	out.CardCount=len(hashes)
	return out,hashes,nil
}

func (p *postgresStore) exportCardRecovery(ctx context.Context,name string,ring *cardvault.KeyRing)([]byte,error){
	var wire []byte
	err:=p.offlineCardRecovery(ctx,name,ring,func(ctx context.Context,tx *sql.Tx,v *cardRecoveryStore)error{
		if err:=verifyCardRecoveryCompleteness(ctx,tx);err!=nil{return err}
		out,_,err:=readRecoveryInventory(ctx,tx,v)
		if err!=nil{return err}
		payload,err:=json.Marshal(out)
		if err!=nil{return errDatabase}
		defer clear(payload)
		wire,err=ring.SealArchive(payload)
		return err
	})
	if err!=nil{return nil,err}
	return wire,nil
}

// The input must be the independently authenticated selected backup. Restore
// only into an empty vault alongside its matching ordinary backup. No
// replacement, merge, activation-state writes or automatic policy changes.
func (p *postgresStore) restoreCardRecovery(ctx context.Context,name string,ring *cardvault.KeyRing,wire []byte)error{
	payload,err:=ring.OpenArchive(wire)
	if err!=nil{return err}
	defer clear(payload)
	var archive recoveryArchive
	if json.Unmarshal(payload,&archive)!=nil||archive.Version!=1||archive.Rows==nil||archive.CardCount<0||archive.CardCount>recoveryArchiveMaxCards||len(archive.Rows)>archive.CardCount{return errDatabase}
	canonical,err:=json.Marshal(archive)
	if err!=nil{return errDatabase}
	defer clear(canonical)
	if !bytes.Equal(canonical,payload){return errDatabase}
	return p.offlineCardRecovery(ctx,name,ring,func(ctx context.Context,tx *sql.Tx,v *cardRecoveryStore)error{
		current,hashes,err:=readRecoveryInventory(ctx,tx,v)
		if err!=nil{return err}
		if len(current.Rows)!=0||current.Namespace!=archive.Namespace||current.Inventory!=archive.Inventory||current.CardCount!=archive.CardCount{return errDatabase}
		previous:=""
		for _,row:=range archive.Rows{
			hash,ok:=hashes[row.ID]
			if !ok||row.ID<=previous||v.authenticateRecord(row.ID,hash,row.KeyID,row.Nonce,row.Ciphertext)!=nil{return errDatabase}
			previous=row.ID
		}
		var expected int
		if err:=tx.QueryRowContext(ctx,"SELECT count(*) FROM chezhi_card_recovery.expected").Scan(&expected);err!=nil||expected!=len(archive.Rows){return errDatabase}
		for _,row:=range archive.Rows{
			if err:=dbExec(ctx,tx,`INSERT INTO chezhi_card_recovery.sealed(card_id,namespace,key_id,nonce,ciphertext) VALUES($1,$2,$3,$4,$5)`,row.ID,v.namespace[:],row.KeyID,row.Nonce,row.Ciphertext);err!=nil{return err}
		}
		return verifyCardRecoveryCompleteness(ctx,tx)
	})
}
