package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type leaseHistoryRow struct {
	Prefix, Order, Source, Device, State string
	Revision int64
	Issued, Expires time.Time
}

type leaseHistoryView struct {
	Actor string
	Rows []leaseHistoryRow
	More bool
	Page int
	Prev, Next string
}

const leaseHistoryPageSize = 20
const leaseHistoryMaxPage = 10000

func leaseHistoryQuery(raw string)(string,int,bool) {
	actor:=""
	number:=1
	parts:=strings.Split(raw,"&")
	if len(parts)<1||len(parts)>3||parts[0]!="view=lease-history"{return "",0,false}
	i:=1
	if len(parts)>i&&strings.HasPrefix(parts[i],"actor="){
		actor=strings.TrimPrefix(parts[i],"actor=")
		if actor!="admin"&&actor!="automatic"{return "",0,false}
		i++
	}
	if len(parts)>i&&strings.HasPrefix(parts[i],"page="){
		value:=strings.TrimPrefix(parts[i],"page=")
		n,err:=strconv.Atoi(value)
		if err!=nil||n<1||n>leaseHistoryMaxPage||strconv.Itoa(n)!=value{return "",0,false}
		number=n
		i++
	}
	if i!=len(parts){return "",0,false}
	return actor,number,true
}

func leaseHistoryActor(raw string)(string,bool) {
	actor,_,ok:=leaseHistoryQuery(raw)
	return actor,ok
}

func leaseHistoryLink(actor string,number int)string{
	link:="/?view=lease-history"
	if actor!=""{link+="&actor="+actor}
	if number>1{link+="&page="+strconv.Itoa(number)}
	return link
}

func (w Web) leaseHistoryEnabled(r *http.Request) bool {
	s,ok:=r.Context().Value(serverRequestKey{}).(serverRequest)
	return ok&&s.config!=nil&&s.secure&&s.config.secure&&s.config.signer!=nil&&w.s!=nil&&w.s.pg!=nil
}

// Read only the current deployment's newest rows. The nonce is used only
// for deterministic ordering, never copied into the presentation record.
func (p *postgresStore) readLeaseHistory(ctx context.Context, deployment string, actor string)(leaseHistoryView,error) {
	return p.readLeaseHistoryPage(ctx,deployment,actor,1)
}

func (p *postgresStore) readLeaseHistoryPage(ctx context.Context, deployment string, actor string, number int)(leaseHistoryView,error) {
	out:=leaseHistoryView{Actor:actor,Page:number}
	if number<1||number>leaseHistoryMaxPage{return out,errDatabase}
	if len(deployment)!=64||(actor!=""&&actor!="admin"&&actor!="automatic"){return out,errDatabase}
	err:=p.transaction(ctx,&sql.TxOptions{ReadOnly:true,Isolation:sql.LevelRepeatableRead},func(ctx context.Context,tx *sql.Tx)error{
		policy,err:=readSigningPolicy(ctx,tx)
		if err!=nil||policy==nil||hex.EncodeToString(policy.scope.Deployment[:])!=deployment{return errDatabase}
		now,err:=databaseProofTime(ctx,tx)
		if err!=nil{return err}
		query:=`WITH recent AS (
			SELECT nonce,card_id,device,revision,issued_at,expires_at,actor
			FROM chezhi_offline_activation.issuance WHERE deployment=$1`
		args:=[]any{deployment,now.Unix()}
		if actor!=""{query+=" AND actor=$3";args=append(args,actor)}
		query+=` ORDER BY issued_at DESC,nonce DESC LIMIT 21 OFFSET `+strconv.Itoa((number-1)*leaseHistoryPageSize)+`)
		SELECT c.prefix,c.ref,r.actor,left(r.device,12),r.revision,r.issued_at,r.expires_at,
			CASE WHEN c.revoked THEN '卡密已吊销'
			WHEN c.expires<=$2::numeric THEN '卡密已过期'
			WHEN r.revision<>c.auth_epoch OR r.device<>c.device THEN '授权版本或绑定已变化'
			WHEN r.expires_at<=$2 THEN '租约已到期'
			WHEN r.issued_at>$2 THEN '签发时间异常'
			ELSE '账本期限内，未确认客户端状态' END
		FROM recent r JOIN public.chezhi_cards c ON c.id=r.card_id
		ORDER BY r.issued_at DESC,r.nonce DESC`
		rows,err:=tx.QueryContext(ctx,query,args...)
		if err!=nil{return errDatabase}
		defer rows.Close()
		for rows.Next(){
			var row leaseHistoryRow
			var issued,expires int64
			if err:=rows.Scan(&row.Prefix,&row.Order,&row.Source,&row.Device,&row.Revision,&issued,&expires,&row.State);err!=nil{return errDatabase}
			if len(out.Rows)==leaseHistoryPageSize{out.More=true;continue}
			row.Issued=time.Unix(issued,0).UTC();row.Expires=time.Unix(expires,0).UTC()
			switch row.Source{case "admin":row.Source="人工签发";case "automatic":row.Source="自动签发";default:return errDatabase}
			out.Rows=append(out.Rows,row)
		}
		return rows.Err()
	})
	if err!=nil{return leaseHistoryView{Actor:actor,Page:number},err}
	if number>1{out.Prev=leaseHistoryLink(actor,number-1)}
	if out.More&&number<leaseHistoryMaxPage{out.Next=leaseHistoryLink(actor,number+1)}
	return out,nil
}

func (w Web) serveLeaseHistory(rw http.ResponseWriter,r *http.Request,authenticated bool) {
	who:=principal(r)
	if !authenticated||who.Name!="admin"||who.Role!="owner"{http.Error(rw,"权限不足",403);return}
	if r.Method!=http.MethodGet{rw.Header().Set("Allow","GET");http.Error(rw,"method not allowed",405);return}
	actor,number,ok:=leaseHistoryQuery(r.URL.RawQuery)
	if !ok||r.URL.ForceQuery||r.URL.RawPath!=""{http.Error(rw,"无效筛选条件",400);return}
	if !w.leaseHistoryEnabled(r){http.Error(rw,"租约记录暂不可用",503);return}
	settings:=r.Context().Value(serverRequestKey{}).(serverRequest)
	scope:=settings.config.signer.policy.scope
	history,err:=w.s.pg.readLeaseHistoryPage(r.Context(),hex.EncodeToString(scope.Deployment[:]),actor,number)
	v:=View{Section:"lease-history",Principal:who,Production:productionUI(r),LeaseHistoryEnabled:true,
		OfflineIssuance:offlineActivationAvailable(settings.config,w.s.pg),LeaseHistory:&history}
	rw.Header().Set("Cache-Control","no-store")
	rw.Header().Set("Content-Type","text/html; charset=utf-8")
	rw.Header().Set("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if err!=nil{v.Error="暂时无法读取租约记录，请稍后刷新。";rw.WriteHeader(503)}
	_ = page.Execute(rw,v)
}
