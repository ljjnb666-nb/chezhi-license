package main

import (
	"fmt"
	"time"
)

// The producer performs file hashing and signature verification off the
// request path. A fresh M9 heartbeat cannot make an old observation fresh.
func pairedBackupRows(mode string,s opsPairedBackup,now time.Time) []opsRow {
	unknown:=func(detail string,tone string)[]opsRow{
		return []opsRow{{"配对备份状态","待确认",detail,tone},
			{"最近配对备份","未知","","neutral"},
			{"独立恢复凭证","未知","未确认有效凭证","neutral"},
			{"异地同步","未知","手机端不能证明电脑当前持有副本","neutral"},
			{"本地存储","未知","","neutral"}}
	}
	if mode=="hold"{return unknown("V12 配置不一致；不使用旧版普通备份状态","warn")}
	if s.Schema!="chezhi.pair.ops.v1"||s.SampledAt.IsZero(){return unknown("尚无配对备份独立采样","neutral")}
	if s.SampledAt.After(now.Add(5*time.Second))||now.Sub(s.SampledAt)>20*time.Minute{return unknown("配对备份采样已过期或时间异常","warn")}
	if s.State=="hold"{return unknown("本地备份或凭证检查异常；保留所有备份","bad")}
	valid:=func(n *int,max int)bool{return n!=nil&&*n>=0&&*n<=max}
	if (s.State!="verified"&&s.State!="empty")||!valid(s.Count,35)||s.LogicalBytes==nil||
		*s.LogicalBytes<0||*s.LogicalBytes>35*(550<<20)||s.FreeBytes==nil||s.CapacityBytes==nil||
		*s.CapacityBytes<=0||*s.CapacityBytes>1<<50||*s.FreeBytes<0||*s.FreeBytes>*s.CapacityBytes{
		return unknown("配对备份采样字段无效","warn")
	}
	if (s.State=="empty")!=(*s.Count==0)||(*s.Count==0&&(!s.LatestAt.IsZero()||*s.LogicalBytes!=0))||
		(*s.Count>0&&(s.LatestAt.IsZero()||s.LatestAt.After(s.SampledAt.Add(5*time.Second))||*s.LogicalBytes<=0)){
		return unknown("配对备份采样不一致","warn")
	}
	if s.ReceiptState=="verified"{
		if !valid(s.Attested,*s.Count)||!valid(s.Stale,*s.Count)||!valid(s.Missing,*s.Count)||
			!valid(s.RetirementReview,*s.Attested)||*s.Attested+*s.Stale+*s.Missing!=*s.Count{
			return unknown("恢复凭证统计不一致","warn")
		}
	}else if s.ReceiptState!="unconfigured"||s.Attested!=nil||s.Stale!=nil||s.Missing!=nil||s.RetirementReview!=nil{
		return unknown("恢复凭证采样无效","warn")
	}
	size:=func(n int64)string{return fmt.Sprintf("%.2f MiB",float64(n)/(1<<20))}
	state:=opsRow{"配对备份状态","完整性通过","独立采样 "+opsDate(s.SampledAt)+"；不代表恢复成功","good"}
	if s.State=="empty"{state=opsRow{"配对备份状态","尚无备份","未发现完整配对备份","warn"}}
	count:=opsRow{"活跃配对备份",fmt.Sprintf("%d / 35 份",*s.Count),"仅完整活跃目录；不含退役备份","neutral"}
	if *s.Count>=35{count.Tone="warn";count.Detail="已达到容量门禁；需人工审查"}
	free:=opsRow{"可用存储",size(*s.FreeBytes), "文件系统总容量 "+size(*s.CapacityBytes),"neutral"}
	if *s.FreeBytes<1<<30{free.Tone="warn";free.Detail="低于 1 GiB；备份可能暂停"}
	receipt:=opsRow{"独立恢复凭证","未配置","尚不能确认独立恢复证据","neutral"}
	sync:=opsRow{"异地同步","未知","无实时电脑端采样；不将历史凭证视为当前同步成功","neutral"}
	review:=opsRow{"待轮换审查","未知","只读展示；不执行清理","neutral"}
	if s.ReceiptState=="verified"{
		receipt=opsRow{"独立恢复凭证",fmt.Sprintf("有效 %d / %d 份",*s.Attested,*s.Count),
			fmt.Sprintf("过期 %d · 缺失 %d；签名为历史恢复声明",*s.Stale,*s.Missing),"neutral"}
		if *s.Attested>0{sync.Detail="存在有效历史异地保管声明；当前异地状态仍未知"}
		if *s.Stale>0||*s.Missing>0||*s.Attested==0{receipt.Tone="warn"}
		review.Value=fmt.Sprintf("%d 份",*s.RetirementReview)
	}
	return []opsRow{state,{"最近配对备份",opsDate(s.LatestAt),"完成时间","neutral"},opsBackupAge(s.LatestAt,now),
		count,{"活跃备份逻辑大小",size(*s.LogicalBytes),"不等于磁盘实际占用","neutral"},free,receipt,sync,review,
		{"保留策略","7 天每日 / 4 周每周","保护最近两份及最近有效恢复凭证；清理需独立许可","neutral"}}
}
