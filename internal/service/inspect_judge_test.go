// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 小柿子 <newxsz@163.com>

package service

import (
	"testing"
	"time"

	"fnwg/internal/model"
	"fnwg/internal/notify"
)

// 判定清单的穷举用例。
//
// 这份清单的价值全在「每一条都对」，而它最容易出的错是**该报的没报**：
// 用户看到一份「全部通过」的报告，就会以为真的没问题 —— 这比报错更危险。
// 因此做法是：先构造一份「处处正常」的事实并断言没有任何异常，
// 再逐项把某一处弄坏，断言恰好出现期望的那一条（key + 等级），
// 并且总数只多了这一条（漏报与误报都会被抓出来）。
func goodFacts() inspectFacts {
	at := time.Date(2026, 9, 20, 3, 30, 0, 0, time.Local)
	return inspectFacts{
		Now: at,
		Health: model.Health{
			AgentUp: true, AgentVersion: "test", Backend: "kernel",
			KernelModule: true, TunDevice: true, UptimeSec: 7200,
		},
		Net: &NetworkCheckResult{
			Healthy:           true,
			ManagedInterfaces: []string{"wg0"},
			SystemDefaults:    []model.DefaultRoute{{Family: 4, Dev: "eth0", Gw: "192.168.1.1"}},
			StrayDefaults:     []model.DefaultRoute{},
			ForeignInterfaces: []model.ForeignInterface{},
			NAT: model.NATStatus{
				Active:        true,
				Sources:       []string{"10.10.0.0/24"},
				WANs:          []string{"eth0"},
				IPForward:     true,
				IsolateActive: true,
				IsolateNets:   []string{"10.10.0.0/24"},
				Checks: []model.NATCheck{
					{Key: "nft", Label: "转发规则", OK: true, Detail: "规则已就绪"},
					{Key: "isolate", Label: "设备间隔离", OK: true, Detail: "隔离规则已就绪"},
				},
			},
			DNS:          model.DNSStatus{Enabled: true, Listen: []string{"10.10.0.1:53"}, Records: 3},
			AccessIssues: []AccessIssue{},
			Messages:     []string{"本应用创建了 1 条连接（wg0）"},
		},
		Ov: &Overview{
			InterfaceCount: 1,
			ServerEndpoint: "nas.example.com:51820",
			Interfaces: []model.Interface{{
				ID: 1, Name: "wg0", Enabled: true, Up: true,
				// 两项功能都开着，才谈得上「有没有生效」（见 judgeInspect 第 ⑦ 段）
				AllowLAN: true, IsolatePeers: true,
			}},
		},
		Notify:        notify.Status{Configured: true},
		Gateway:       model.GatewayEntry{Configured: true, Ready: true, Path: "/tmp/gw.sock"},
		HasGateway:    true,
		BackupEnabled: true,
		BackupLast:    &BackupRunState{At: at.AddDate(0, 0, -1), OK: true, File: "fn-wireguard-backup-1.json"},
	}
}

// itemOf 取出某个 key 的结论。
func itemOf(items []InspectItem, key string) (InspectItem, bool) {
	for _, it := range items {
		if it.Key == key {
			return it, true
		}
	}
	return InspectItem{}, false
}

func TestJudgeInspectAllGood(t *testing.T) {
	items := judgeInspect(goodFacts())
	errs, warns, passed := countReport(items)
	if errs != 0 || warns != 0 {
		t.Fatalf("处处正常的事实不该报出异常：errors=%d warnings=%d items=%+v", errs, warns, items)
	}
	if passed != len(items) {
		t.Fatalf("通过项计数不对：passed=%d items=%d", passed, len(items))
	}
	// 每一项都必须有一条结论（含通过）：少一条就意味着那项检查根本没跑，
	// 而报告看起来仍然「全部通过」—— 这正是最危险的失败方式。
	for _, key := range []string{
		"agent", "kernel", "apply", "net", "gateway", "iface-down", "nat", "isolate",
		"access", "foreign", "dns", "endpoint", "notify", "backup",
	} {
		it, ok := itemOf(items, key)
		if !ok {
			t.Fatalf("缺少检查项 %q（报告会显示成「全部通过」）", key)
		}
		if it.Level != InspectOK {
			t.Fatalf("%s 在正常事实下应当是 ok，实际 %s：%s", key, it.Level, it.Detail)
		}
	}
}

func TestJudgeInspectProblems(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(*inspectFacts)
		key    string
		level  string
		// gone 是「这条检查项应当整条消失」的 key（数据读不到时不假装通过）
		gone []string
	}{
		{
			name:   "后台服务没运行",
			break_: func(f *inspectFacts) { f.Health.AgentUp = false; f.Health.Error = "socket 不存在" },
			key:    "agent",
			level:  InspectError,
		},
		{
			// 兼容模式功能正常，是一条**状态**而不是待办：它长期成立且用户无事可做，
			// 报成警告会让顶栏永远是黄的、待处理清单永远挂着一条「无需手动操作」的项。
			name:   "内核模块没有、兼容模式可用",
			break_: func(f *inspectFacts) { f.Health.KernelModule = false },
			key:    "compat",
			level:  InspectOK,
		},
		{
			name:   "内核模块与兼容模式都不可用",
			break_: func(f *inspectFacts) { f.Health.KernelModule = false; f.Health.TunDevice = false },
			key:    "kernel",
			level:  InspectError,
		},
		{
			// 「配置看起来改好了、其实没写进内核」必须能看见：真机上它只躺在运行记录里，
			// 用户遇到的是「重启后组网断了、界面一切正常、保存一下就恢复」，无从判断原因。
			name: "最近一次配置下发失败",
			break_: func(f *inspectFacts) {
				f.Health.Error = "有 1 条连接未能下发 —— wg3：创建用户态接口失败"
			},
			key:   "apply",
			level: InspectError,
		},
		{
			name: "系统默认路由被本应用占用",
			break_: func(f *inspectFacts) {
				f.Net.StrayDefaults = []model.DefaultRoute{{Family: 4, Dev: "wg0"}}
				f.Net.Healthy = false
			},
			key:   "net",
			level: InspectError,
		},
		{
			name:   "桌面入口没就绪",
			break_: func(f *inspectFacts) { f.Gateway.Ready = false; f.Gateway.Detail = "socket 在但没人监听" },
			key:    "gateway",
			level:  InspectError,
		},
		{
			name:   "已启用的连接没工作",
			break_: func(f *inspectFacts) { f.Ov.Interfaces[0].Up = false },
			key:    "iface-down",
			level:  InspectError,
		},
		{
			name: "内网访问某一层没过",
			break_: func(f *inspectFacts) {
				f.Net.NAT.Checks = append(f.Net.NAT.Checks,
					model.NATCheck{Key: "wan", Label: "出口网卡", OK: false, Detail: "探测不到", Fix: "到「连接」里选择出口网卡"})
			},
			key:   "nat",
			level: InspectWarning,
		},
		{
			name: "设备间隔离没生效",
			break_: func(f *inspectFacts) {
				f.Net.NAT.Checks[1] = model.NATCheck{Key: "isolate", Label: "设备间隔离", OK: false, Detail: "规则未生效", Fix: "点重新应用"}
			},
			key:   "isolate",
			level: InspectWarning,
		},
		{
			name: "访问控制配置互相矛盾",
			break_: func(f *inspectFacts) {
				f.Net.AccessIssues = []AccessIssue{{Key: "scope", Title: "通行范围与隔离冲突", Detail: "10.10.0.0/24 同时被放行与隔离", Fix: "取消其中一个"}}
			},
			key:   "access:scope:0",
			level: InspectWarning,
		},
		{
			name: "疑似残留网卡",
			break_: func(f *inspectFacts) {
				f.Net.ForeignInterfaces = []model.ForeignInterface{{Name: "wg9", ListenPort: 51820}}
			},
			key:   "foreign",
			level: InspectWarning,
		},
		{
			name:   "没填对外地址",
			break_: func(f *inspectFacts) { f.Ov.ServerEndpoint = "" },
			key:    "endpoint",
			level:  InspectWarning,
		},
		{
			// 「已填写」不等于「每条连接都连得回来」：地址里写死端口时，
			// 一个外部端口同一时刻只能转给一条连接，其余连接的二维码都指着同一个门。
			// 只报「已填写」会让巡检给出一份「一切正常」的报告，而其中一条怎么都连不上。
			name: "对外地址写死端口而其余连接监听别的端口",
			break_: func(f *inspectFacts) {
				f.Ov.InterfaceCount = 2
				f.Ov.Interfaces = append(f.Ov.Interfaces,
					model.Interface{ID: 2, Name: "wg1", Enabled: true, Up: true, ListenPort: 51821})
			},
			key:   "endpoint",
			level: InspectWarning,
		},
		{
			// 不带端口是推荐写法：每条连接各用自己的端口，巡检应当报通过而不是制造待办。
			// 它属于「状态类结论」，Fix 写「无需处理」即可（报告里会渲染这一段）。
			name: "对外地址不带端口时不应报异常",
			break_: func(f *inspectFacts) {
				f.Ov.ServerEndpoint = "nas.example.com"
				f.Ov.InterfaceCount = 2
				f.Ov.Interfaces[0].ListenPort = 51820
				f.Ov.Interfaces = append(f.Ov.Interfaces,
					model.Interface{ID: 2, Name: "wg1", Enabled: true, Up: true, ListenPort: 51821})
			},
			key:   "endpoint",
			level: InspectOK,
		},
		{
			name:   "通知地址本身有问题",
			break_: func(f *inspectFacts) { f.Notify.Problem = "不是合法的 http(s) 地址" },
			key:    "notify",
			level:  InspectWarning,
		},
		{
			name: "通知最近一次投递失败",
			break_: func(f *inspectFacts) {
				f.Notify.Last = &notify.Result{OK: false, Message: "连接超时", At: f.Now}
			},
			key:   "notify",
			level: InspectWarning,
		},
		{
			name:   "域名解析开了但没监听",
			break_: func(f *inspectFacts) { f.Net.DNS.Listen = []string{}; f.Net.DNS.Note = "没有可用的隧道地址" },
			key:    "dns",
			level:  InspectWarning,
		},
		{
			name:   "计划备份最近一次失败",
			break_: func(f *inspectFacts) { f.BackupLast.OK = false; f.BackupLast.Error = "目标目录不可写" },
			key:    "backup",
			level:  InspectError,
		},
		{
			name:   "计划备份开着但还没跑过",
			break_: func(f *inspectFacts) { f.BackupLast = nil },
			key:    "backup",
			level:  InspectWarning,
		},
		{
			name:   "网络自检读不到",
			break_: func(f *inspectFacts) { f.Net = nil; f.NetErr = "后台服务没有响应" },
			key:    "net-unreadable",
			level:  InspectWarning,
			// 数据没读到就不能假装通过：依赖它的检查项整条消失，
			// 而不是留下一堆「正常」把用户骗过去。
			gone: []string{"net", "nat", "isolate", "foreign", "dns"},
		},
		{
			name:   "连接状态读不到",
			break_: func(f *inspectFacts) { f.Ov = nil; f.OvErr = "读取概览失败" },
			key:    "ov-unreadable",
			level:  InspectWarning,
			gone:   []string{"iface-down", "endpoint"},
		},
		{
			// 两端设备地址成对重复的成因之一，而现象只是「访问不了对端的某几台设备」——
			// 与成因之间的关系用户完全推不出来，必须由体检持续说出来。
			name: "本机连接网段与对端已占用网段重叠",
			break_: func(f *inspectFacts) {
				f.SiteOccupied = []string{"10.12.0.0/24"}
				f.SiteOverlap = []string{"连接「wg2」的 10.12.0.0/24"}
			},
			key:   "site-subnet-overlap",
			level: InspectWarning,
		},
		{
			// 有台账但不重叠时必须报「没重复」而不是警告：误报会让人去改本来没问题的网段。
			// 没有台账（老邀请导入的）时则整条不出现 —— 宁可不说话，也不说一句无用的结论。
			name: "有对端台账但没有重叠",
			break_: func(f *inspectFacts) {
				f.SiteOccupied = []string{"10.12.0.0/24"}
				f.SiteOverlap = nil
			},
			key:   "site-subnet-overlap",
			level: InspectOK,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodFacts()
			c.break_(&f)
			items := judgeInspect(f)

			it, ok := itemOf(items, c.key)
			if !ok {
				t.Fatalf("应当报出 %q，实际只有 %+v", c.key, keysOf(items))
			}
			if it.Level != c.level {
				t.Fatalf("%s 的等级应当是 %s，实际 %s（%s）", c.key, c.level, it.Level, it.Detail)
			}
			if it.Title == "" || it.Detail == "" {
				t.Fatalf("%s 缺标题或事实说明：%+v", c.key, it)
			}
			// 警告与错误都要给出一条能照着做的建议
			if it.Fix == "" {
				t.Fatalf("%s 没有给出处理建议", c.key)
			}
			for _, key := range c.gone {
				if _, still := itemOf(items, key); still {
					t.Fatalf("%q 在数据读不到时不该出现（会造成假通过）", key)
				}
			}
			// 除了这一条，其余项仍然正常 —— 一条故障不该把整份报告染红
			errs, warns, _ := countReport(items)
			if c.level == InspectError && errs != 1 {
				t.Fatalf("错误项数不对：%d（items=%+v）", errs, keysOf(items))
			}
			if c.level == InspectWarning && (warns != 1 || errs != 0) {
				t.Fatalf("警告项数不对：warns=%d errs=%d（items=%+v）", warns, errs, keysOf(items))
			}
			// 状态类结论（ok）无论如何都不该把报告染色，也不该进「待处理事项」
			if c.level == InspectOK && (errs != 0 || warns != 0) {
				t.Fatalf("状态类结论不该产生异常：warns=%d errs=%d（items=%+v）", warns, errs, keysOf(items))
			}
		})
	}
}

// TestJudgeInspectDemoMode 演示模式（内存后端）不参与「内核能力」的判断。
//
// 它既不碰内核也不碰网卡，能力位必然报「无模块、无 TUN」——
// 照真实口径就会得到一条永远成立、却毫无意义的结论，还会让开发环境常驻红点。
func TestJudgeInspectDemoMode(t *testing.T) {
	f := goodFacts()
	f.Health.Backend = "mock"
	f.Health.KernelModule = false
	f.Health.TunDevice = false
	it, ok := itemOf(judgeInspect(f), "kernel")
	if !ok || it.Level != InspectOK {
		t.Fatalf("演示模式下不该报内核能力问题：%+v", it)
	}
	if _, compat := itemOf(judgeInspect(f), "compat"); compat {
		t.Fatal("演示模式下不该出现「正在使用兼容模式」")
	}
}

// TestJudgeInspectSkipsInactiveFeatures 没开的开关不该产生「待确认」。
//
// 后端在内网访问没被任何连接启用时，仍会给出「尚未下发：没有打开内网访问开关的连接」
// 这类检查项。若一律当成问题，报告里就会长期挂着一条「已开启，但还没真正生效」——
// 而用户什么都没开。定期报告最怕这种噪音：它一旦开始说无用的话，就没人再看了。
func TestJudgeInspectSkipsInactiveFeatures(t *testing.T) {
	f := goodFacts()
	// 两项功能都没开，而后端照旧给出「未下发」的检查项
	f.Ov.Interfaces[0].AllowLAN = false
	f.Ov.Interfaces[0].IsolatePeers = false
	f.Net.NAT.Active = false
	f.Net.NAT.IsolateActive = false
	f.Net.NAT.IsolateNets = nil
	f.Net.NAT.Checks = []model.NATCheck{
		{Key: "rules", Label: "转发规则", OK: false, Detail: "尚未下发：没有已启用且打开了「内网访问」开关的连接"},
		{Key: "isolate", Label: "设备间隔离", OK: false, Detail: "尚未下发：没有已启用且打开了「设备间隔离」开关的连接"},
	}

	items := judgeInspect(f)
	for _, key := range []string{"nat", "isolate"} {
		if it, ok := itemOf(items, key); ok {
			t.Fatalf("没开的功能不该报出 %q：%s / %s", key, it.Title, it.Detail)
		}
	}
	if errs, warns, _ := countReport(items); errs != 0 || warns != 0 {
		t.Fatalf("没开的功能不该产生待确认项：errs=%d warns=%d（%+v）", errs, warns, keysOf(items))
	}
}

// TestJudgeInspectKeepsRealNatProblem 真开着却没生效时必须报出来（别把上面那条修过头）。
func TestJudgeInspectKeepsRealNatProblem(t *testing.T) {
	f := goodFacts()
	f.Net.NAT.Checks = append(f.Net.NAT.Checks,
		model.NATCheck{Key: "rules", Label: "转发规则", OK: false, Detail: "规则内容与期望一致但内核里查不到（可能被其它工具清理过）", Fix: "点「立即应用」重新下发"})

	it, ok := itemOf(judgeInspect(f), "nat")
	if !ok || it.Level != InspectWarning {
		t.Fatalf("开着却未生效的内网访问必须报出来：%+v", it)
	}
	if it.Detail == "" || it.Fix == "" {
		t.Fatalf("报出来就要说清事实与处置：%+v", it)
	}
}

// TestJudgeInspectEgressIsWarningNotNatFailure 回归真机反馈：设备选了「在外上网也走家里」、
// 连接又没有下发 DNS 时，报告里出现的是
// 「「允许设备访问家里内网」已开启，但还没真正生效」——
// 用户一切正常（设备本来就用公共 DNS），只能对着这句话反复检查那个已经打开的开关。
//
// 正确做法：单列一条「待确认」，且转发规则本身仍判为正常。
func TestJudgeInspectEgressIsWarningNotNatFailure(t *testing.T) {
	f := goodFacts()
	f.Net.NAT.Checks = append(f.Net.NAT.Checks, model.NATCheck{
		Key: "egress", Label: "设备出网", OK: false, Warn: true,
		Detail: "连接「wg0」没有给设备下发 DNS", Fix: "把「是否下发 DNS」设为「下发给设备」",
	})

	items := judgeInspect(f)
	it, ok := itemOf(items, "egress")
	if !ok {
		t.Fatalf("应单独给出「设备出网」这条待确认项，实际: %v", keysOf(items))
	}
	if it.Level != InspectWarning {
		t.Fatalf("应当是待确认（warning）而不是异常，实际: %s", it.Level)
	}
	if it.Title != "「在外上网也走家里」的设备没有下发 DNS" {
		t.Fatalf("标题不能说成「内网访问还没生效」，实际: %s", it.Title)
	}
	// 转发规则本身是好的：那条结论必须保持正常，否则问题的方向就被带偏了。
	if nat, ok := itemOf(items, "nat"); !ok || nat.Level != InspectOK {
		t.Fatalf("转发规则正常时「内网访问」那条仍应是正常，实际: %+v", nat)
	}
}

func keysOf(items []InspectItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Key+"="+it.Level)
	}
	return out
}
