package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"chezhi.local/licenseprototype/internal/cardvault"
)

// exportPairedSnapshot is an internal consistency primitive, not a backup
// publisher. The caller MUST run a native pg_dump with --snapshot=<id>
// against the exact same database, excluding sealed TABLE DATA. It must
// complete before returning from dump. The caller may publish neither half
// unless this function and independent file checks succeed.
//
// Unlike the stopped-maintenance exporter, a dedicated shared deployment
// lease permits ordinary business writes but fences cooperating offline
// migration and policy changes. The repeatable-read snapshot is acquired
// AFTER the lease, and shared by the vault reader and native pg_dump.
// No new public route, key lifecycle change or restore capability.
func (p *postgresStore) exportPairedSnapshot(ctx context.Context,name,mode string,ring *cardvault.KeyRing,dump func(context.Context,string)error)([]byte,error){
	if name==""||ring==nil||dump==nil||(mode!="test"&&mode!="server"){return nil,errDatabase}
	ctx,cancel:=context.WithTimeout(ctx,2*time.Minute)
	defer cancel()
	conn,binding,_,err:=acquireDeployment(ctx,p.db,mode)
	if err!=nil{return nil,err}
	defer closeDeploymentConnection(conn)
	tx,err:=conn.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelRepeatableRead,ReadOnly:true})
	if err!=nil{return nil,errDatabase}
	defer tx.Rollback()
	// The callback uses the same deadline. Keep the exporter alive while native pg_dump imports/reads it.
	if err:=dbExec(ctx,tx,"SET LOCAL idle_in_transaction_session_timeout = '125s'");err!=nil{return nil,err}
	var matchedName bool
	if err:=tx.QueryRowContext(ctx,"SELECT current_database()=$1",name).Scan(&matchedName);err!=nil||!matchedName{return nil,errDeployment}
	actual,matched,err:=deploymentState(ctx,tx)
	if err!=nil||!matched||actual!=binding{return nil,errDeployment}
	if err:=verifyMigratorRole(ctx,tx);err!=nil{return nil,err}
	version,err:=schemaVersion(ctx,tx)
	if err!=nil||version!=cardRecoveryMigrationVersion{return nil,errDatabase}
	if err:=verifyCardRecoveryCatalog(ctx,tx);err!=nil{return nil,err}
	v:=&cardRecoveryStore{vault:ring}
	var ns []byte
	if err:=tx.QueryRowContext(ctx,"SELECT namespace FROM chezhi_card_recovery.policy WHERE singleton").Scan(&ns);err!=nil||len(ns)!=len(v.namespace){return nil,errDatabase}
	copy(v.namespace[:],ns)
	if err:=v.checkPolicy(ctx,tx);err!=nil{return nil,err}
	if err:=verifyCardRecoveryCompleteness(ctx,tx);err!=nil{return nil,err}
	var snapshot string
	if err:=tx.QueryRowContext(ctx,"SELECT pg_export_snapshot()").Scan(&snapshot);err!=nil||snapshot==""{return nil,errDatabase}
	out,_,err:=readRecoveryInventory(ctx,tx,v)
	if err!=nil{return nil,err}
	payload,err:=json.Marshal(out)
	if err!=nil{return nil,errDatabase}
	defer clear(payload)
	wire,err:=ring.SealArchive(payload)
	if err!=nil{return nil,err}
	if err:=dump(ctx,snapshot);err!=nil{return nil,errors.New("paired database dump failed")}
	if err:=ctx.Err();err!=nil{return nil,errDatabase}
	if err:=tx.Commit();err!=nil{return nil,errDatabase}
	return wire,nil
}
