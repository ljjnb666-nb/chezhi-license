package main

type auditEvent struct {
	code, label, tone string
}

// Ordinary audit events are independent of the restricted card-reveal ledger.
var auditEvents = []auditEvent{
	{"issue", "生成卡密", "ok"},
	{"bind", "绑定设备", ""},
	{"unbind", "解除绑定", "info"},
	{"revoke", "吊销授权", "danger"},
	{"login_success", "登录成功", ""},
	{"login_failed", "登录失败", ""},
	{"logout", "退出登录", ""},
	{"logout_all", "退出全部会话", ""},
	{"password_changed", "更新管理员密码", "warn"},
	{"password_failed", "密码验证失败", "warn"},
	{"runtime_mode_changed", "切换运行模式并清理会话", ""},
	{"security_recovered", "恢复后重置安全状态", "info"},
	{"support_config", "更新客服设置", "info"},
	{"plans_config", "更新套餐", "info"},
	{"member-create", "添加成员", ""},
	{"member-reset", "重置成员凭据", "info"},
	{"member-role", "调整成员角色", ""},
	{"member-disable", "停用成员", "danger"},
	{"member-enable", "启用成员", "ok"},
}

func auditEventFor(action string) auditEvent {
	for _, event := range auditEvents {
		if event.code == action {
			return event
		}
	}
	return auditEvent{label: "其他操作"}
}

func auditLabel(action string) string {
	return auditEventFor(action).label
}

func (a Audit) EventCode() string {
	if event := auditEventFor(a.Action); event.code != "" {
		return event.code
	}
	return "unknown"
}

func (a Audit) EventTone() string {
	return auditEventFor(a.Action).tone
}

func (Dashboard) AuditActions() []string {
	actions := make([]string, 0, len(auditEvents))
	for _, event := range auditEvents {
		actions = append(actions, event.code)
	}
	return actions
}
