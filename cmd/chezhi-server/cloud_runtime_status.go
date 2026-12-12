package main

import (
    "encoding/json"
    "time"
)

type cloudRuntimeRow struct { Name, State, Health string }
type cloudRuntimeView struct { Fresh bool; Sample string; Rows []cloudRuntimeRow }

func parseCloudRuntime(raw []byte,node,deployment,manifest string,now time.Time)*cloudRuntimeView{
    if len(raw)>cloudResourceLimit||!cloudValidNode(node)||!cloudValidNode(deployment)||
        !cloudDigestPattern.MatchString(manifest)||manifest=="0000000000000000000000000000000000000000000000000000000000000000"{return nil}
    o,ok:=cloudObject(raw,"schema","node_id","deployment_id","manifest_sha256","sampled_at_unix","roles")
    if !ok{return nil}
    for k,want:=range map[string]string{"schema":"chezhi.cloud.runtime-status.v1","node_id":node,"deployment_id":deployment,"manifest_sha256":manifest}{
        var v string
        if json.Unmarshal(o[k],&v)!=nil||v!=want{return nil}
    }
    unix,ok:=cloudUint(o["sampled_at_unix"],7258118400)
    if !ok||unix<946684800||int64(unix)>now.Unix(){return nil}
    roles:=[]string{"postgres","origin","license-gateway","admin-gateway","private-unix"}
    names:=[]string{"数据库","授权服务","授权网关","管理网关","私有管理中继"}
    r,ok:=cloudObject(o["roles"],roles...)
    if !ok{return nil}
    states:=map[string]string{"unknown":"未核验","created":"已创建","running":"容器运行中","paused":"已暂停","restarting":"重启中","removing":"移除中","exited":"已停止","dead":"容器异常","failed":"异常退出"}
    health:=map[string]string{"unknown":"未核验","not_configured":"未配置健康检查","not_running":"未运行","starting":"健康检查启动中","healthy":"Docker 健康检查通过","unhealthy":"Docker 健康检查失败"}
    v:=&cloudRuntimeView{Sample:time.Unix(int64(unix),0).UTC().Format("2006-01-02 15:04:05")+" UTC"}
    for i,role:=range roles{
        fields,ok:=cloudObject(r[role],"state","health")
        if !ok{return nil}
        var s,h string
        if json.Unmarshal(fields["state"],&s)!=nil||json.Unmarshal(fields["health"],&h)!=nil||states[s]==""||health[h]==""{return nil}
        if s=="unknown" && h!="unknown" || s=="running" && (h=="unknown"||h=="not_running") ||
            s!="running" && s!="unknown" && h!="not_running"{return nil}
        v.Rows=append(v.Rows,cloudRuntimeRow{names[i],states[s],health[h]})
    }
    if now.Unix()-int64(unix)>180{v.Rows=nil;return v}
    v.Fresh=true
    return v
}
