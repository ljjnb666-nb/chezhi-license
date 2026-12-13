package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"chezhi.local/licenseprototype/web"
)

const opsSchema = "chezhi.ops.v1"
const opsMaxSnapshot = 64 << 10

type opsProbe struct {
	Status string
	HTTP   *int
}
type opsConnector struct {
	State            string
	Connections      *int
	DisconnectEvents *int      `json:"disconnect_events"`
	LastRecovery     time.Time `json:"last_recovery"`
	ReadyHTTP        *int      `json:"ready_http"`
}
type opsExternal struct {
	Status                      string
	Up, Down, Unknown, Expected int
	SampledAt                   time.Time `json:"sampled_at"`
	WindowStart                 time.Time `json:"window_start"`
}
type opsEvent struct {
	Kind, Service string
	At            time.Time
}
type opsBackup struct {
	At               time.Time
	Bytes            *int64
	Retention        *int
	Checksum, Decode string
	Restore          string
	RestoreAt        time.Time `json:"restore_at"`
}
type opsPairedBackup struct {
	Schema string
	SampledAt time.Time `json:"sampled_at"`
	State string
	Count *int
	LogicalBytes *int64 `json:"logical_bytes"`
	FreeBytes *int64 `json:"free_bytes"`
	CapacityBytes *int64 `json:"capacity_bytes"`
	LatestAt time.Time `json:"latest_at"`
	ReceiptState string `json:"receipt_state"`
	Attested, Stale, Missing *int
	RetirementReview *int `json:"retirement_review"`
}

type opsSnapshot struct {
	BackupMode string `json:"backup_mode"`
	PairedBackup opsPairedBackup `json:"paired_backup"`
	Schema                                                                                                          string
	SampledAt                                                                                                       time.Time `json:"sampled_at"`
	Model, System, CPU, Version                                                                                     string
	CPUPercent, MemoryTotal, MemoryAvailable, DiskTotal, DiskAvailable, Battery, Temperature, Uptime, ServiceUptime *int64
	Charging                                                                                                        *bool
	Connectors                                                                                                      map[string]opsConnector
	Local                                                                                                           map[string]opsProbe
	Processes                                                                                                       map[string]string
	External                                                                                                        map[string]opsExternal
	Certificates                                                                                                    map[string]time.Time
	Backup                                                                                                          opsBackup
	Events                                                                                                          []opsEvent
	HistorySince                                                                                                    time.Time `json:"history_since"`
}
type opsRow struct{ Name, Value, Detail, Tone string }
type opsDisplayEvent struct{ Time, Service, Category, Advice string }
type opsResource struct { Name, Value string; Percent int; Known bool }
type opsSummary struct { Name, Value, Detail, Tone, Target string }
type opsView struct {
    Cloud *cloudResourceView
    CloudController *cloudControllerView
    CloudRuntime *cloudRuntimeView
    CloudOpsEntry *cloudOpsEntryView
	Freshness, Age string
	BackupMode string
	Summary []opsSummary
	Resources []opsResource
	Fresh                                                     bool
	Sample, Hours, Category, History                          string
	Device, Services, Network, Certificates, External, Backup []opsRow
	Events                                                    []opsDisplayEvent
	Categories                                                []opsRow
}

var opsServices = []struct{ key, name string }{
	{"database", "PostgreSQL"}, {"source", "卡密授权服务"}, {"license_gateway", "V2 授权网关"},
	{"admin_gateway", "管理网关"}, {"license", "授权 Tunnel"}, {"admin", "管理 Tunnel"},
	{"runit", "runit 守护"}, {"watch", "R2 健康监控"}, {"backup", "自动备份"},
}
var opsCategories = []struct{ key, name, advice string }{
	{"network", "网络不可达", "检查手机网络和出站连接。"},
	{"dns", "DNS 解析失败", "检查手机的默认网络及系统 DNS。"},
	{"tls", "TLS 校验失败", "核对证书有效期、主机名和信任链。"},
	{"disconnected", "边缘连接断开", "核对连接数和后续恢复事件。"},
	{"recovered", "边缘连接恢复", "确认公网探针已恢复。"},
	{"backup_failed", "备份失败", "在本机核验归档和剩余存储。"},
}
var safeOpsLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+()/-]{0,63}$`)

func opsQuery(raw string) (string, string, bool) {
	q, err := url.ParseQuery(raw)
	if err != nil || len(raw) > 128 {
		return "", "", false
	}
	for key, values := range q {
		if len(values) != 1 || key != "view" && key != "ops_hours" && key != "ops_event" {
			return "", "", false
		}
	}
	if q.Get("view") != "server" {
		return "", "", false
	}
	hours := "24"
	if q.Has("ops_hours") {
		hours = q.Get("ops_hours")
	}
	if hours != "1" && hours != "24" && hours != "168" {
		return "", "", false
	}
	kind := q.Get("ops_event")
	if q.Has("ops_event") {
		valid := false
		for _, k := range opsCategories {
			valid = valid || kind == k.key
		}
		if kind != "" && !valid {
			return "", "", false
		}
	}
	return hours, kind, true
}

func readOpsSnapshot(path string) opsSnapshot {
	var snapshot opsSnapshot
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 {
		return snapshot
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() > opsMaxSnapshot {
		return snapshot
	}
	f, err := os.Open(path)
	if err != nil {
		return snapshot
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) {
		return snapshot
	}
	data, err := io.ReadAll(io.LimitReader(f, opsMaxSnapshot+1))
	if err != nil || len(data) > opsMaxSnapshot || json.Unmarshal(data, &snapshot) != nil || snapshot.Schema != opsSchema {
		return opsSnapshot{}
	}
	return snapshot
}

func (w Web) serveOps(rw http.ResponseWriter, r *http.Request, v View, authenticated bool) {
	if !authenticated || v.Principal.Role != "owner" {
		http.Error(rw, "权限不足", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		browserError(rw, r, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/server.webmanifest" {
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Content-Type", "application/manifest+json")
		_, _ = io.WriteString(rw, `{"name":"澈知科技 · 服务器管理","short_name":"服务器管理","id":"/?view=server","start_url":"/?view=server","scope":"/","display":"standalone","theme_color":"#f5f5f7","background_color":"#f5f5f7","lang":"zh-CN"}`)
		return
	}
	hours, kind, ok := opsQuery(r.URL.RawQuery)
	if !ok {
		http.Error(rw, "无效的筛选条件", http.StatusBadRequest)
		return
	}
	var snapshot opsSnapshot
	// The cloud edition must never consume a phone snapshot, even if a
	// legacy file happens to be present. U2 will add a separate schema/source.
	if !web.CloudAdminUI {
		if home, err := os.UserHomeDir(); err == nil {
			snapshot = readOpsSnapshot(filepath.Join(home, ".chezhi-m9", "snapshot.json"))
		}
	}
	v.Production = productionUI(r)
	v.LeaseHistoryEnabled = w.leaseHistoryEnabled(r)
	v.OfflineIssuance = w.offlineIssuanceNav(r,v.Principal.Role)
	v.Ops = opsPresentation(snapshot, v.Now, hours, kind)
    if web.CloudAdminUI {
        now:=time.Now()
        v.Ops.Cloud=loadCloudResources(now)
        v.Ops.CloudController=loadCloudController(now)
        v.Ops.CloudRuntime=loadCloudRuntime(now)
        if v.Production && v.Principal.Name=="admin" && v.Principal.Role=="owner" {
            v.Ops.CloudOpsEntry=loadCloudOpsEntry(now)
        }
    }
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Content-Security-Policy", adminWorkspaceOpsCSP)
	if err := page.Execute(rw, v); err != nil {
		log.Print("ops render failed")
	}
}

func opsDate(t time.Time) string {
	if t.IsZero() || t.Year() < 2000 || t.Year() > 2200 {
		return "未知"
	}
	return t.UTC().Format("2006-01-02 15:04:05") + " UTC"
}
func opsNumber(n *int64, min, max int64, format func(int64) string) string {
	if n == nil || *n < min || *n > max {
		return "未知"
	}
	return format(*n)
}
func opsCount(n *int) string {
	if n == nil || *n < 0 || *n > 1000000 {
		return "未知"
	}
	return strconv.Itoa(*n)
}
func opsText(raw string) string {
	if !safeOpsLabel.MatchString(raw) {
		return "未知"
	}
	return raw
}
func opsFlag(status string) (string, string) {
	switch status {
	case "pass", "ready", "running", "up":
		return "正常", "good"
	case "fail", "down", "escalate":
		return "异常", "bad"
	case "disabled":
		return "未启用", "neutral"
	case "stopped":
		return "已停止", "warn"
	case "stale":
		return "已过期", "warn"
	case "waiting_for_network", "waiting_for_connector", "backoff", "local_dependency_failed", "probe_unavailable", "supervisor_unavailable", "maintenance_locked", "restart_requested", "restart_failed", "state_changed", "process_changed":
		return "待恢复", "warn"
	}
	return "未知", "neutral"
}
func opsStateRow(name, status, detail string) opsRow {
	label, tone := opsFlag(status)
	return opsRow{name, label, detail, tone}
}

// Resource percentages are display-only, with no invented fallback values.
func opsResourcePercent(name string, n *int64) opsResource {
	r:=opsResource{Name:name,Value:"未知"}
	if n!=nil&&*n>=0&&*n<=100{r.Known=true;r.Percent=int(*n);r.Value=fmt.Sprintf("%d%%",*n)}
	return r
}

func opsResourceUsed(name string, available,total *int64) opsResource {
	if available==nil||total==nil||*total<=0||*total>1<<50||*available<0||*available>*total{return opsResourcePercent(name,nil)}
	n:=100*(*total-*available)/ *total
	return opsResourcePercent(name,&n)
}

// Group summaries describe observed checks, never overall system health.
// A single failed check dominates; unknown and disabled are not success.
func summarizeOps(name,target string,rows []opsRow) opsSummary {
	var good,bad,warn,unknown int
	for _,row:=range rows{switch row.Tone{case "good":good++;case "bad":bad++;case "warn":warn++;default:unknown++}}
	out:=opsSummary{Name:name,Target:target,Tone:"neutral",Value:"待确认",
		Detail:fmt.Sprintf("正常 %d · 异常 %d · 注意 %d · 未确认/未启用 %d",good,bad,warn,unknown)}
	switch{case bad>0:out.Value="存在异常";out.Tone="bad"
	case warn>0:out.Value="需要关注";out.Tone="warn"
	case unknown>0||len(rows)==0:
	default:out.Value="已采样检查正常";out.Tone="good"}
	return out
}

func opsBackupAge(at,now time.Time) opsRow {
	row:=opsRow{Name:"备份时效",Value:"未知",Detail:"每日备份；超过 48 小时提示检查",Tone:"neutral"}
	if at.IsZero()||at.Year()<2000||at.After(now){return row}
	if now.Sub(at)>48*time.Hour{row.Value="超过 48 小时";row.Tone="warn"}else{row.Value="48 小时以内";row.Tone="good"}
	return row
}

func opsPresentation(s opsSnapshot, now time.Time, hours, kind string) *opsView {
	v := &opsView{Fresh: !s.SampledAt.IsZero() && !s.SampledAt.After(now.Add(5*time.Second)) && now.Sub(s.SampledAt) <= 100*time.Second,
		Sample: opsDate(s.SampledAt), Hours: hours, Category: kind, History: "未知"}
	v.Freshness="快照缺失"
	v.Age="未知"
	switch{
	case s.SampledAt.IsZero():
	case s.SampledAt.After(now.Add(5*time.Second)):v.Freshness="采样时间异常"
	case !v.Fresh:v.Freshness="快照已过期"
	default:
		v.Freshness="当前快照"
		age:=now.Sub(s.SampledAt);if age<0{age=0}
		v.Age=fmt.Sprintf("%d 秒前",int64(age/time.Second))
	}
	if !v.Fresh {
		s = opsSnapshot{}
	}
	v.Resources=[]opsResource{
		opsResourcePercent("CPU 使用率",s.CPUPercent),
		opsResourceUsed("内存使用率",s.MemoryAvailable,s.MemoryTotal),
		opsResourceUsed("存储使用率",s.DiskAvailable,s.DiskTotal),
		opsResourcePercent("电池电量",s.Battery),
	}
	duration := func(n int64) string { return (time.Duration(n) * time.Second).String() }
	pct := func(n int64) string { return fmt.Sprintf("%d%%", n) }
	size := func(n int64) string { return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30)) }
	space := func(a, b *int64) string { return opsNumber(a, 0, 1<<50, size) + " / " + opsNumber(b, 0, 1<<50, size) }
	charging := "未知"
	if s.Charging != nil {
		charging = "未接充电电源"
		if *s.Charging {
			charging = "已接充电电源"
		}
	}
	v.Device = []opsRow{
		{Name: "设备型号", Value: opsText(s.Model)}, {Name: "系统版本", Value: opsText(s.System)},
		{Name: "CPU", Value: opsText(s.CPU), Detail: opsNumber(s.CPUPercent, 0, 100, pct)},
		{Name: "可用内存 / 总内存", Value: space(s.MemoryAvailable, s.MemoryTotal)},
		{Name: "可用存储 / 总存储", Value: space(s.DiskAvailable, s.DiskTotal)},
		{Name: "电池电量", Value: opsNumber(s.Battery, 0, 100, pct), Detail: charging},
		{Name: "电池温度", Value: opsNumber(s.Temperature, -400, 1000, func(n int64) string { return fmt.Sprintf("%.1f °C", float64(n)/10) })},
		{Name: "系统运行时长", Value: opsNumber(s.Uptime, 0, 1000000000, duration)},
		{Name: "授权服务运行时长", Value: opsNumber(s.ServiceUptime, 0, 1000000000, duration)},
		{Name: "部署版本", Value: opsText(s.Version)},
	}
	if s.Uptime != nil && *s.Uptime >= 0 && *s.Uptime <= 1000000000 {
		v.Device[7].Detail = "开机 " + opsDate(s.SampledAt.Add(-time.Duration(*s.Uptime)*time.Second))
	}
	details := map[string]string{"database": "接受连接", "source": "HTTPS 源站就绪", "license_gateway": "TLS 和 V2 路由", "admin_gateway": "TLS 和未登录拦截", "runit": "进程存在", "watch": "R2 快照新鲜度", "backup": "最新归档校验"}
	for _, service := range opsServices {
		status := s.Local[service.key].Status
		detail := details[service.key]
		if http := s.Local[service.key].HTTP; http != nil && *http >= 100 && *http <= 599 {
			detail += fmt.Sprintf(" · HTTP %d", *http)
		}
		if service.key == "license" || service.key == "admin" {
			status = s.Connectors[service.key].State
			detail = "连接器就绪"
		}
		if service.key == "backup" && (s.BackupMode=="paired" || s.BackupMode=="hold") {
			rows:=pairedBackupRows(s.BackupMode,s.PairedBackup,now)
			row:=rows[0]
			v.Services=append(v.Services,opsRow{service.name,row.Value,"配对归档观察；不代表恢复成功",row.Tone})
			continue
		}
		if service.key == "backup" {
			status = s.Backup.Checksum
			detail="归档摘要；不代表恢复成功"
			age:=opsBackupAge(s.Backup.At,now)
			if status=="pass"&&(age.Tone!="good"||s.Backup.Decode!="pass"){
				if age.Tone=="warn"{status="stale"}else{status=""}
			}
			if s.Backup.Decode=="fail"{status="fail"}
		}
		if status==""{detail="暂无可确认的探测结果"}
		if process := s.Processes[service.key]; process == "running" || process == "stopped" {
			detail = strings.TrimSpace(detail + " · 进程 " + map[string]string{"running": "存在", "stopped": "未找到"}[process])
		}
		v.Services = append(v.Services, opsStateRow(service.name, status, strings.TrimPrefix(detail, "· ")))
	}
	for _, name := range []string{"license", "admin"} {
		label := map[string]string{"license": "授权 Tunnel", "admin": "管理 Tunnel"}[name]
		c := s.Connectors[name]
		v.Network = append(v.Network, opsRow{label, opsCount(c.Connections), "留存断线事件 " + opsCount(c.DisconnectEvents) + " · 最近注册 " + opsDate(c.LastRecovery), ""})
		t := s.Certificates[name]
		v.Certificates = append(v.Certificates, opsCert(label+"公网证书", t, now))
	}
	v.Certificates = append(v.Certificates, opsCert("授权源站证书", s.Certificates["source"], now), opsCert("管理网关证书", s.Certificates["admin_gateway"], now))
	for _, entry := range []struct{ key, name string }{{"license_contract", "公网授权输入契约"}, {"admin_access_edge", "Cloudflare Access 边缘"}, {"admin_backend", "认证后的管理后台"}} {
		v.External = append(v.External, opsExternalRow(entry.name, s.External[entry.key], now))
	}
	v.Backup = []opsRow{
		{Name: "最近自动备份", Value: opsDate(s.Backup.At), Detail: opsNumber(s.Backup.Bytes, 0, 1<<50, func(n int64) string { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) })},
		opsStateRow("归档摘要校验", s.Backup.Checksum, "SHA-256"),
		opsStateRow("归档解码", s.Backup.Decode, "pg_restore 解码"),
		opsStateRow("恢复入库演练", s.Backup.Restore, opsDate(s.Backup.RestoreAt)),
		{Name: "配置保留周期", Value: opsCount(s.Backup.Retention), Detail: "按最近完整日备份份数"},
		opsBackupAge(s.Backup.At,now),
	}
	// Backup summary requires archive age, checksum, decode AND independent
	// restore evidence; a checksum cannot prove an actual database restore.
	v.Summary=[]opsSummary{
		summarizeOps("本地服务","ops-services",v.Services),
		summarizeOps("公网探测","ops-external",v.External),
		summarizeOps("证书有效期","ops-network",v.Certificates),
		summarizeOps("备份与恢复","ops-backup",[]opsRow{v.Backup[1],v.Backup[2],v.Backup[3],v.Backup[5]}),
	}
	if s.BackupMode=="paired" || s.BackupMode=="hold" {
		v.BackupMode="paired"
		v.Backup=pairedBackupRows(s.BackupMode,s.PairedBackup,now)
		v.Summary[3]=summarizeOps("备份与恢复","ops-backup",v.Backup)
	}
	v.History = opsDate(s.HistorySince)
	h, _ := strconv.Atoi(hours)
	for _, cat := range opsCategories {
		v.Categories = append(v.Categories, opsRow{Name: cat.key, Value: cat.name})
	}
	for _, event := range s.Events {
		if event.At.IsZero() || event.At.After(now) || now.Sub(event.At) > time.Duration(h)*time.Hour || kind != "" && event.Kind != kind {
			continue
		}
		for _, entry := range opsServices {
			if entry.key != event.Service {
				continue
			}
			for _, cat := range opsCategories {
				if cat.key == event.Kind {
					v.Events = append(v.Events, opsDisplayEvent{opsDate(event.At), entry.name, cat.name, cat.advice})
				}
			}
		}
		if len(v.Events) >= 60 {
			break
		}
	}
	return v
}

func opsExternalRow(name string, probe opsExternal, now time.Time) opsRow {
	unknown := opsStateRow(name, "", "暂无当前统计")
	if probe.SampledAt.IsZero() || probe.SampledAt.After(now.Add(5*time.Second)) ||
		now.Sub(probe.SampledAt) > 15*time.Minute || probe.WindowStart.IsZero() ||
		probe.WindowStart.After(probe.SampledAt) || probe.SampledAt.Sub(probe.WindowStart) >= 24*time.Hour {
		return unknown
	}
	if probe.Expected < 1 || probe.Expected > 288 ||
		probe.Up < 0 || probe.Up > probe.Expected ||
		probe.Down < 0 || probe.Down > probe.Expected ||
		probe.Unknown < 0 || probe.Unknown > probe.Expected {
		return unknown
	}
	observed := probe.Up + probe.Down
	total := observed + probe.Unknown
	latestCount := map[string]int{"up": probe.Up, "down": probe.Down, "unknown": probe.Unknown}
	if total > probe.Expected || latestCount[probe.Status] == 0 {
		return unknown
	}
	availability := "未知"
	if observed > 0 {
		availability = fmt.Sprintf("%.2f%%", 100*float64(probe.Up)/float64(observed))
	}
	detail := fmt.Sprintf("可用率 %s · 采样覆盖 %d/%d · 有明确结果 %d/%d · 未知 %d · 漏采 %d",
		availability, total, probe.Expected, observed, probe.Expected, probe.Unknown, probe.Expected-total)
	return opsStateRow(name, probe.Status, detail)
}

func opsCert(label string, t, now time.Time) opsRow {
	status := ""
	if !t.IsZero() && t.Year()>=2000 && t.Year()<=2200 {
		status = "pass"
		if !t.After(now) {return opsRow{label,"已到期",opsDate(t),"bad"}}
		if t.Sub(now)<=14*24*time.Hour{return opsRow{label,"即将到期",opsDate(t),"warn"}}
	}
	return opsStateRow(label, status, opsDate(t))
}
