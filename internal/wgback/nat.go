// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 小柿子 <newxsz@163.com>

//go:build linux

package wgback

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"

	"fnwg/internal/model"
)

// 本文件用 nftables 落地「允许设备访问家里内网」。
//
// 规则只写在**本应用专用的表**里：
//
//	table inet fn-wireguard {
//	    chain fnwg_forward      { type filter hook forward      priority filter; }
//	    chain fnwg_postrouting  { type nat    hook postrouting  priority srcnat; }
//	}
//
// 表内只有两类规则，全部限定「源地址属于本应用的隧道网段」：
//
//	ip saddr <隧道网段> accept                          # 转发放行
//	ip saddr <隧道网段> oifname "<出口网卡>" masquerade  # 源地址改写
//
// 因为匹配条件里带了源网段，NAS 自身流量的源地址是局域网地址，永远匹配不到，
// 所以 FN Connect / 应用市场 / Docker 等系统功能完全不受影响。
//
// 关闭开关时整表删除（表是我们的，删除它即可完全撤销），不需要逐条跟踪。
const (
	// natTableName 是本应用专用的 nftables 表名。
	natTableName = "fn-wireguard"
	// natForwardChain / natPostChain 是表内两个链的名字。
	natForwardChain = "fnwg_forward"
	natPostChain    = "fnwg_postrouting"
	// ifNameSize 与内核 IFNAMSIZ 一致，匹配 oifname 时需要补齐到该长度。
	ifNameSize = 16
)

// natMarker 打在本应用创建的规则上（UserData），用于精确识别与删除。
// 绝不依赖「位置」或「内容猜测」去删系统的规则。
var natMarker = []byte("fnwg-nat")

// natMarkerACL 是「按设备限制内网访问目标」规则的标记。
//
// 与 natMarker 分开：这两类规则都落在转发链上，且都可能是 accept（白名单）与 drop（拒绝），
// 只用「是不是丢弃」区分不出来 —— 按标记数才能确认它们各自都还在。
var natMarkerACL = []byte("fnwg-acl")

// natMarkerSite 是「站点间源地址改写」规则的标记。
//
// 与 natMarker 分开：这类规则同样写在源地址改写链上，但语义不同（改写目标是站点连接、
// 而不是出口网卡）。混用同一个标记时，「出口网卡改写规则是否存在」的判定会把它们算进去，
// 于是规则其实丢了却报「正常」。
var natMarkerSite = []byte("fnwg-snat")

func nftConn() (*nftables.Conn, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("连接 nftables 失败（请确认内核支持 nf_tables 且拥有 CAP_NET_ADMIN）: %w", err)
	}
	return c, nil
}

// findNATTable 查找本应用专用表；不存在返回 nil。
func findNATTable(c *nftables.Conn) (*nftables.Table, error) {
	tables, err := c.ListTables()
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if t.Name == natTableName && t.Family == nftables.TableFamilyINet {
			return t, nil
		}
	}
	return nil, nil
}

// matchSrcIPv4 生成「ip saddr <cidr>」的匹配表达式；IPv6 返回 nil（暂不支持）。
func matchSrcIPv4(n *net.IPNet) []expr.Any { return matchIPv4(n, true) }

// matchDstIPv4 生成「ip daddr <cidr>」的匹配表达式（回程方向使用）。
func matchDstIPv4(n *net.IPNet) []expr.Any { return matchIPv4(n, false) }

func matchIPv4(n *net.IPNet, src bool) []expr.Any {
	if n == nil || n.IP.To4() == nil {
		return nil
	}
	mask := n.Mask
	if len(mask) == 16 {
		mask = mask[12:]
	}
	if len(mask) != 4 {
		return nil
	}
	network := n.IP.Mask(n.Mask).To4()
	if network == nil {
		return nil
	}
	offset := uint32(16) // ip daddr
	if src {
		offset = 12 // ip saddr
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: []byte{0, 0, 0, 0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: network},
	}
}

// matchOifName 生成「oifname "<name>"」的匹配表达式。
func matchOifName(name string) []expr.Any {
	return matchIfName(expr.MetaKeyOIFNAME, name)
}

// matchIIfName 生成「iifname "<name>"」的匹配表达式。
func matchIIfName(name string) []expr.Any {
	return matchIfName(expr.MetaKeyIIFNAME, name)
}

func matchIfName(key expr.MetaKey, name string) []expr.Any {
	buf := make([]byte, ifNameSize)
	copy(buf, name)
	return []expr.Any{
		&expr.Meta{Key: key, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: buf},
	}
}

// parseIPNet 解析 CIDR 并返回网段（保留主机位，由调用方按需 mask）。
func parseIPNet(cidr string) (*net.IPNet, error) {
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return nil, fmt.Errorf("网段 %q 非法: %w", cidr, err)
	}
	return n, nil
}

// syncNATLocked 让专用表里的规则（内网访问 + 设备间隔离）与全部连接的期望态一致。
func (b *linuxBackend) syncNATLocked(specs []model.InterfaceSpec, opts ApplyOptions, diff *Diff) {
	plan, requested, isolateRequested := b.planNATLocked(specs)

	if opts.DryRun {
		if plan.Enable {
			diff.Append("（预演）将启用内网访问：%s", DescribeNAT(plan))
		}
		if plan.Isolate {
			diff.Append("（预演）将启用设备间隔离：%s", DescribeIsolation(plan))
		}
		if msg := DescribeSiteMasq(plan); msg != "" {
			diff.Append("（预演）%s", msg)
		}
		return
	}

	// 记录两组「开关是否打开」与「未能生效的原因」，供界面逐层诊断：
	// 用户看到的现象只是「连上了但访问不了家里其它设备」或「设备之间还能互访」，
	// 卡在哪一层必须能一句话说清，否则用户只会反复检查那些其实已经打开的开关。
	// 内容不变时 Save 不会产生磁盘写入，稳态下不会带来额外 IO。
	b.state.SetNATState(requested, plan.SkipReason)
	if isolateRequested {
		b.state.SetIsolateState(true, plan.IsolateSources, plan.IsolateReason)
	} else {
		b.state.SetIsolateState(false, nil, "")
	}
	_ = b.state.Save()

	fingerprint := plan.Fingerprint()

	// 转发开关必须**每轮**确认，不能只在重建规则时检查：
	// 从旧版本升级上来时规则内容没有变化，会走「无需重建」分支，
	// 若不在这里确认，之前没开过的内核转发就永远不会被打开，修复等于没生效。
	//
	// 只在真的要做内网转发时才开：设备间隔离不需要转发开关，
	// 不应该因为一个隔离开关就去改内核的全局设置。
	// 站点间源地址改写同样走转发路径，因此也要求转发开关。
	if plan.Enable || len(plan.SiteMasq) > 0 {
		turned, err := b.ensureIPForward()
		if err != nil {
			diff.Append("启用内网访问失败：%v", err)
			return
		}
		if turned {
			b.state.SetIPForwardByUs(true)
			diff.Append("已开启内核转发（net.ipv4.ip_forward=1）：否则数据包在转发前就会被内核丢弃")
		}
	}

	// 规则内容与内核现状都一致时才跳过；否则重建。
	// 顺带也修复了「规则被其它工具清理掉」的情况。
	if fingerprint != "" && fingerprint == b.state.NATFingerprint() && b.rulesPresent(plan) {
		return
	}

	// 内容有变化（或需要关闭）：先把上一次留下的痕迹全部撤掉，再按当前决策重建
	removed := b.clearNATLocked()

	if plan.Empty() {
		b.state.SetNAT("", nil, nil)
		b.state.SetNATSite(nil, nil)
		_ = b.state.Save()
		if removed {
			diff.Append("已关闭内网访问与设备间隔离，相关规则已移除")
		}
		if plan.SkipReason != "" {
			diff.Append("内网访问未启用：%s", plan.SkipReason)
		}
		if plan.IsolateReason != "" {
			diff.Append("设备间隔离未生效：%s", plan.IsolateReason)
		}
		return
	}

	if err := b.ensureNATTableLocked(plan); err != nil {
		diff.Append("下发转发规则失败：%v", err)
		return
	}
	b.state.SetNAT(fingerprint, plan.Sources, plan.WANs)
	b.state.SetNATSite(SiteMasqDevs(plan), SiteMasqSubnets(plan))
	_ = b.state.Save()
	if plan.Enable {
		diff.Append("已启用内网访问：%s", DescribeNAT(plan))
	}
	if plan.Isolate {
		diff.Append("%s", DescribeIsolation(plan))
	}
	if msg := DescribeSiteMasq(plan); msg != "" {
		diff.Append("%s", msg)
	}
}

// planNATLocked 依据全部连接计算内网访问与设备隔离决策。
//
// 后两个返回值分别表示「是否有连接打开了内网访问开关」与「是否有连接打开了
// 设备间隔离开关」。开关是用户意图，规则是否真的生效取决于环境条件，
// 两者分开表达，界面才能说清卡在哪一层。
func (b *linuxBackend) planNATLocked(specs []model.InterfaceSpec) (NATPlan, bool, bool) {
	sources := []string{}
	siteSources := []string{}
	isoSources := []string{}
	tunnels := []string{}
	siteNAT := []SiteNATInput{}
	anyLAN := false
	anyIsolate := false
	for _, s := range specs {
		if !s.Up {
			// 没启用的连接里不可能有设备，它的网段既不需要放行也不需要隔离。
			continue
		}
		subnets := specSubnets(s)
		tunnels = append(tunnels, subnets...)
		if s.IsolatePeers {
			anyIsolate = true
			isoSources = append(isoSources, subnets...)
		}
		// 对端站点网段（站点到站点互联）：对端局域网里的主机把包送进来时，
		// 源地址是**对端局域网网段**，落在本连接隧道网段之外。
		// 少了这一项，现象就是「隧道通、对端 NAS 自己能访问本机内网，
		// 但对端局域网里的机器访问不了」—— 最容易漏的一环。
		remote := peerSiteSubnets(s, subnets)
		if s.AllowLAN {
			anyLAN = true
			sources = append(sources, subnets...)
			siteSources = append(siteSources, remote...)
		}
		// 需要主动把流量送进对端内网的连接（站点互联/异地组网，路由方式为 client）：
		// 为本机设备发往对端内网的流量做源地址改写，否则对端会因源地址不在准入地址里而丢弃。
		if s.RouteTable == model.RouteTableClient && len(remote) > 0 {
			siteNAT = append(siteNAT, SiteNATInput{Dev: s.Name, Remote: remote})
		}
	}

	input := NATPlanInput{
		Enabled:          anyLAN,
		SourceSubnets:    sources,
		PeerSubnets:      siteSources,
		PeerRestrictions: peerRestrictions(specs, tunnels),
		TunnelInterfaces: b.state.ManagedCopy(),
		IsolateRequested: anyIsolate,
		IsolateSubnets:   isoSources,
		TunnelSubnets:    tunnels,
		SiteNAT:          siteNAT,
	}
	// 出口网卡与主机网段只在真的要做内网访问时才去探测：
	// 它们都要读内核路由表，没必要每 10 秒为一个没打开的开关付这份代价。
	if anyLAN {
		input.WANInterfaces, input.WANReason = b.wanInterfacesLocked()
		input.HostNetworks = b.hostNetworksLocked()
	}
	return PlanNAT(input), anyLAN, anyIsolate
}

// specSubnets 返回一条连接的全部隧道网段（已做掩码归一化）。
func specSubnets(s model.InterfaceSpec) []string {
	out := []string{}
	for _, a := range s.Addresses {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(a)); err == nil {
			out = append(out, maskedCIDR(n))
		}
	}
	return out
}

// wanInterfacesLocked 返回可用作转发出口的网卡（排除隧道网卡），
// 并给出探测不到时的**具体**原因，供界面直接展示。
//
// 探测分两步，第二步只在第一步无解时执行：
//
//	① 扫描内核路由表里的默认路由（含全部路由表）；
//	② 让内核自己做一次路由查询（UDP socket 不发送任何数据包），再把结果
//	   源地址映射回网卡。有些环境里「默认路由」并不是一条 dst_len 为 0 的
//	   条目（nexthop 对象、ip rule 策略路由），只有这步才问得出来真正的出口。
func (b *linuxBackend) wanInterfacesLocked() ([]string, string) {
	cands := b.routeWANCandidatesLocked()
	wans, reason := PickWANs(cands)
	if len(wans) > 0 {
		return wans, ""
	}
	if dev := probeEgressDevLocked(); dev != "" {
		cands = append(cands, b.classifyWANLocked(dev, true))
		if viaProbe, _ := PickWANs(cands); len(viaProbe) > 0 {
			return viaProbe, ""
		}
	}
	return nil, reason
}

// routeWANCandidatesLocked 把路由表里的默认路由转成候选事实。
func (b *linuxBackend) routeWANCandidatesLocked() []WANCandidate {
	cands := []WANCandidate{}
	for _, r := range defaultRoutesLocked() {
		dev := routeDevName(r)
		if dev == "" {
			cands = append(cands, WANCandidate{})
			continue
		}
		cands = append(cands, b.classifyWANLocked(dev, false))
	}
	if !hasResolvedWAN(cands) {
		// netlink 一条默认路由都没能定位到网卡时的兜底：/proc/net/route 是内核的直接快照
		for _, dev := range defaultDevsFromProc() {
			cands = append(cands, b.classifyWANLocked(dev, false))
		}
	}
	return cands
}

// hasResolvedWAN 判断候选里是否至少有一条能定位到具体网卡。
func hasResolvedWAN(cands []WANCandidate) bool {
	for _, c := range cands {
		if c.Dev != "" {
			return true
		}
	}
	return false
}

// classifyWANLocked 把网卡名转成候选事实：是否是隧道、是否处于启用状态。
func (b *linuxBackend) classifyWANLocked(name string, fromProbe bool) WANCandidate {
	c := WANCandidate{Dev: name, Up: true, FromProbe: fromProbe}
	if l, err := netlink.LinkByName(name); err == nil {
		c.Up = l.Attrs().Flags&net.FlagUp != 0
		if l.Type() == "wireguard" {
			// 内核里类型为 wireguard 的网卡（包括不是本应用创建的历史残留）
			// 一律不能作为转发出口，否则设备流量会被再塞回隧道。
			c.Tunnel = true
		}
	}
	if b.state.IsManaged(name) {
		c.Tunnel = true
	}
	return c
}

// defaultRoutesLocked 读取系统**全部路由表**中的默认路由。
//
// 两个关键点，缺一个就会出现「明明有默认网关却探测不到出口网卡」：
//  1. 必须显式走 eachRoute（带表过滤的通配值）：netlink 库默认会跳过非 main 表，
//     而默认路由并不一定放在 main 表 —— 策略路由、多出口分流都会放到自定义表里。
//  2. 用 Iter 版本：内核在 dump 途中被打断（NLM_F_DUMP_INTR，例如 Docker 正在
//     增删路由）时，已读到的部分仍会逐条交给我们，而不是整批丢弃。
func defaultRoutesLocked() []netlink.Route {
	out := []netlink.Route{}
	_ = eachRoute(netlink.FAMILY_V4, func(r netlink.Route) {
		if isDefaultRoute(r) {
			out = append(out, r)
		}
	})
	return out
}

// isDefaultRoute 判断一条路由是否为默认路由。
//
// 大多数内核在 dump 时会省略 RTA_DST（Dst 为 nil），但并非所有内核都如此，
// 因此这里同时接受「Dst 为 nil」与「前缀长度为 0」两种形态。
func isDefaultRoute(r netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, _ := r.Dst.Mask.Size()
	return ones == 0
}

// routeDevName 解析一条路由对应的网卡名，兼容普通路由与多路径（ECMP）路由。
func routeDevName(r netlink.Route) string {
	if r.LinkIndex != 0 {
		if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
			return l.Attrs().Name
		}
	}
	for _, nh := range r.MultiPath {
		if nh == nil || nh.LinkIndex == 0 {
			continue
		}
		if l, err := netlink.LinkByIndex(nh.LinkIndex); err == nil {
			return l.Attrs().Name
		}
	}
	return ""
}

// defaultDevsFromProc 读取 /proc/net/route 里默认路由的网卡名。
// 作为最后一道兜底：极少数环境下 netlink 读不到，但这里一定能读到。
func defaultDevsFromProc() []string {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	out := []string{}
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 { // 表头
			continue
		}
		// 字段：Iface Destination Gateway Flags RefCnt Use Metric Mask MTU ...
		// 默认路由的 Destination 与 Mask 都是全 0。
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		if !contains(out, fields[0]) {
			out = append(out, fields[0])
		}
	}
	return out
}

// probeEgressDevLocked 让内核自己回答「出口网卡是谁」。
//
// 连一个 UDP socket 到公网地址并不会发出任何数据包，只是让内核查一次路由表；
// 读回它选定的源地址，再按地址找到所属网卡。相比自己扫描路由表，
// 这种方式天然覆盖 ip rule 策略路由与 nexthop 对象等复杂配置。
func probeEgressDevLocked() string {
	links, err := netlink.LinkList()
	if err != nil {
		return ""
	}
	for _, dst := range []string{"223.5.5.5:53", "1.1.1.1:53", "8.8.8.8:53"} {
		conn, err := net.Dial("udp4", dst)
		if err != nil {
			continue
		}
		local, _ := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if local == nil || local.IP == nil {
			continue
		}
		for _, l := range links {
			addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if a.IPNet != nil && a.IPNet.IP.Equal(local.IP) {
					return l.Attrs().Name
				}
			}
		}
	}
	return ""
}

// hostNetworksLocked 返回主机上除本应用隧道之外的全部网段，用于冲突检测。
func (b *linuxBackend) hostNetworksLocked() []string {
	out := []string{}
	links, err := netlink.LinkList()
	if err != nil {
		return out
	}
	for _, l := range links {
		if b.state.IsManaged(l.Attrs().Name) {
			continue
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.IPNet == nil || a.IPNet.IP.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, maskedCIDR(a.IPNet))
		}
	}
	return out
}

// ensureNATTableLocked 按决策重建专用表。
// 表完全属于本应用，因此用「整表重建」保证结果确定，无需逐条跟踪。
func (b *linuxBackend) ensureNATTableLocked(plan NATPlan) error {
	c, err := nftConn()
	if err != nil {
		return err
	}

	// 旧表已在 clearNATLocked 中删除，这里直接重建
	tbl := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: natTableName})

	// 转发放行链。注意：本链的 accept 不会覆盖系统链里的 drop
	//（nftables 中 accept 只对当前基链生效，之后的基链仍会继续判定），
	// 因此它的作用是把本应用的意图写在明处；真正决定成败的是系统链的策略，
	// 由 ensureSystemForwardLocked 处理。
	fwd := c.AddChain(&nftables.Chain{
		Table:    tbl,
		Name:     natForwardChain,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
	})
	post := c.AddChain(&nftables.Chain{
		Table:    tbl,
		Name:     natPostChain,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	})

	// 隔离规则必须排在最前面：nftables 以「第一条匹配的规则」作为终局判定，
	// 若把它们放在后面的放行规则之后，丢弃永远轮不到生效，
	// 用户看到的就是「隔离开关打开了但设备还能互访」。
	isoApplied := addIsolationRules(c, tbl, fwd, plan)

	// 按设备的内网访问范围：白名单放行 + 该设备 → 内网的拒绝，
	// 必须排在下面的网段级放行**之前**，否则那条 `ip saddr <隧道网段> accept` 先匹配上，
	// 拒绝规则永远轮不到生效 —— 用户看到的就是「限制了却还能访问」。
	aclApplied := addPeerTargetRules(c, tbl, fwd, plan)

	// 站点间源地址改写：设备 → 对端内网的流量在本机是「隧道进、隧道出」，
	// 改写成站点连接自己的地址后，对端只需要认识「对面 NAS」即可。
	siteApplied := addSiteMasqRules(c, tbl, post, plan)

	applied := 0
	for _, src := range plan.Sources {
		n, err := parseIPNet(src)
		if err != nil {
			continue
		}
		out := matchSrcIPv4(n)
		if len(out) == 0 {
			continue
		}
		applied++
		// 出方向：设备 → 家里内网
		c.AddRule(&nftables.Rule{
			Table:    tbl,
			Chain:    fwd,
			Exprs:    append(append([]expr.Any{}, out...), &expr.Verdict{Kind: expr.VerdictAccept}),
			UserData: natMarker,
		})
		for _, wan := range plan.WANs {
			// 回程：家里内网 → 设备。
			// 少了这条，回包会被转发链丢掉，表现为「有去无回、ping 不通」。
			back := matchIIfName(wan)
			back = append(back, matchDstIPv4(n)...)
			c.AddRule(&nftables.Rule{
				Table:    tbl,
				Chain:    fwd,
				Exprs:    append(back, &expr.Verdict{Kind: expr.VerdictAccept}),
				UserData: natMarker,
			})
			// 源地址改写
			ex := append([]expr.Any{}, out...)
			ex = append(ex, matchOifName(wan)...)
			ex = append(ex, &expr.Masq{})
			c.AddRule(&nftables.Rule{
				Table:    tbl,
				Chain:    post,
				Exprs:    ex,
				UserData: natMarker,
			})
		}
	}
	if applied == 0 && isoApplied == 0 && aclApplied == 0 && siteApplied == 0 {
		c.DelTable(tbl)
		_ = c.Flush()
		return fmt.Errorf("没有可用的 IPv4 隧道网段")
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("下发转发规则失败: %w", err)
	}
	if !plan.Enable {
		// 只下发了隔离规则（或站点间改写）：系统转发链的兜底放行是为「设备访问内网」准备的，
		// 这里既不需要，往里插放行规则还会削弱隔离的语义。
		return nil
	}
	return b.ensureSystemForwardLocked(c, plan)
}

// addSiteMasqRules 写入「站点间源地址改写」规则，返回实际写入的条数。
//
// 每条规则形如：
//
//	ip saddr <本机隧道网段> ip daddr <对端内网网段> oifname "<站点连接>" masquerade
//
// 三处匹配都写死在规则里（源、目标、出口），因此它只会命中「本机设备 → 对端内网」
// 这一种流量：局域网主机的源地址不在本机隧道网段里，NAS 自身流量的目标通常不是对端内网，
// 都不会被改写。出口限定为站点连接本身，也不会把流量塞回其它隧道。
func addSiteMasqRules(c *nftables.Conn, tbl *nftables.Table, chain *nftables.Chain, plan NATPlan) int {
	n := 0
	for _, r := range plan.SiteMasq {
		src, err := parseIPNet(r.Src)
		if err != nil {
			continue
		}
		dst, err := parseIPNet(r.Dst)
		if err != nil {
			continue
		}
		sp, dp := matchSrcIPv4(src), matchDstIPv4(dst)
		if len(sp) == 0 || len(dp) == 0 {
			continue // IPv6 等无法表达的写法：整条跳过，不写半条规则
		}
		ex := append(append([]expr.Any{}, sp...), dp...)
		ex = append(ex, matchOifName(r.Dev)...)
		ex = append(ex, &expr.Masq{})
		c.AddRule(&nftables.Rule{
			Table:    tbl,
			Chain:    chain,
			Exprs:    ex,
			UserData: natMarkerSite,
		})
		n++
	}
	return n
}

// addIsolationRules 写入设备间隔离规则，返回实际写入的条数。
//
// 每条规则形如：
//
//	ip saddr <被隔离的隧道网段> ip daddr <隧道网段> drop
//
// 用 drop 而不是 reject：drop 在所有内核版本上行为一致，也不需要内核生成 ICMP
// 差错报文（在转发路径上生成 ICMP 依赖 conntrack 与内核版本，失败时更难排查）。
// 代价是设备侧表现为「超时」而不是「立即拒绝」，这个取舍是有意为之。
func addIsolationRules(c *nftables.Conn, tbl *nftables.Table, chain *nftables.Chain, plan NATPlan) int {
	n := 0
	for _, pair := range plan.IsolationRules() {
		from, err := parseIPNet(pair[0])
		if err != nil {
			continue
		}
		to, err := parseIPNet(pair[1])
		if err != nil {
			continue
		}
		ex := matchSrcIPv4(from)
		ex = append(ex, matchDstIPv4(to)...)
		if len(ex) == 0 {
			continue
		}
		c.AddRule(&nftables.Rule{
			Table:    tbl,
			Chain:    chain,
			Exprs:    append(ex, &expr.Verdict{Kind: expr.VerdictDrop}),
			UserData: natMarker,
		})
		n++
	}
	return n
}

// addPeerTargetRules 写入「按设备限制内网访问目标」的规则，返回实际写入的条数。
//
// 两类规则，**顺序不能反**：
//  1. 白名单放行（restrict 设备允许的目标，可带端口）—— 必须在前面，否则连允许的目标也被挡；
//  2. 该设备 → 内网各网段的丢弃 —— 把不在白名单里的访问挡掉。
//
// 它们排在网段级放行之前（见调用处），因此对 inherit 的设备没有任何影响：
// 那些设备不在这些规则的源地址里，规则根本匹配不到它们。
//
// 用 drop 而不是 reject，与设备间隔离同一理由（见 addIsolationRules）：
// drop 行为在所有内核版本上一致，也不需要内核在转发路径上生成 ICMP 差错报文。
func addPeerTargetRules(c *nftables.Conn, tbl *nftables.Table, chain *nftables.Chain, plan NATPlan) int {
	n := 0
	for _, r := range plan.PeerAllow {
		src, err := parseIPNet(r.Src)
		if err != nil {
			continue
		}
		dst, err := parseIPNet(r.Dst)
		if err != nil {
			continue
		}
		base := matchSrcIPv4(src)
		base = append(base, matchDstIPv4(dst)...)
		if len(base) == 0 {
			continue
		}
		if r.Port <= 0 {
			c.AddRule(&nftables.Rule{
				Table:    tbl,
				Chain:    chain,
				Exprs:    append(base, &expr.Verdict{Kind: expr.VerdictAccept}),
				UserData: natMarkerACL,
			})
			n++
			continue
		}
		// 带端口的目标：TCP / UDP 各一条（这个字段表达的就是「服务」，两种协议都要放）。
		for _, proto := range []string{"tcp", "udp"} {
			dport := matchDport(proto, r.Port)
			if len(dport) == 0 {
				continue
			}
			ex := append([]expr.Any{}, base...)
			ex = append(ex, dport...)
			c.AddRule(&nftables.Rule{
				Table:    tbl,
				Chain:    chain,
				Exprs:    append(ex, &expr.Verdict{Kind: expr.VerdictAccept}),
				UserData: natMarkerACL,
			})
			n++
		}
	}
	for _, pair := range plan.PeerDeny {
		src, err := parseIPNet(pair[0])
		if err != nil {
			continue
		}
		dst, err := parseIPNet(pair[1])
		if err != nil {
			continue
		}
		ex := matchSrcIPv4(src)
		ex = append(ex, matchDstIPv4(dst)...)
		if len(ex) == 0 {
			continue
		}
		c.AddRule(&nftables.Rule{
			Table:    tbl,
			Chain:    chain,
			Exprs:    append(ex, &expr.Verdict{Kind: expr.VerdictDrop}),
			UserData: natMarkerACL,
		})
		n++
	}
	return n
}

// matchDport 生成「meta l4proto <proto> <proto> dport <port>」的匹配表达式。
//
// 与源/目标匹配同一口径，只写 IPv4 的传输层匹配：带端口的目标因此只对 IPv4 生效。
// 返回空切片表示没法表达（端口非法），调用方应跳过该条，而不是写出半条规则。
func matchDport(proto string, port int) []expr.Any {
	if port <= 0 || port > 65535 {
		return nil
	}
	num := byte(6) // tcp
	if proto == "udp" {
		num = 17
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{num}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(port >> 8), byte(port & 0xff)}},
	}
}

const ipForwardPath = "/proc/sys/net/ipv4/ip_forward"

// ipForwardEnabled 读取内核是否允许转发。
func ipForwardEnabled() bool {
	raw, err := os.ReadFile(ipForwardPath)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
}

// ensureIPForward 确保内核允许转发，返回是否由本次调用开启。
//
// 这一步不可省略：转发关闭时，数据包在进入 FORWARD 链之前就被内核丢掉了，
// NAT 规则写得再对也没有用（表现为「开关开了但还是不通」）。
//
// 这是内核的全局开关，但 NAS 自身的流量不经过转发路径，所以开启它不会影响
// 系统自身的网络；装过 Docker 的机器上通常本来就是开着的。
// 出于安全考虑，本应用只负责开启、不负责还原（关闭内网访问后仍保持开启），
// 以免影响机器上其它依赖转发的服务。
func (b *linuxBackend) ensureIPForward() (bool, error) {
	if ipForwardEnabled() {
		return false, nil
	}
	if err := os.WriteFile(ipForwardPath, []byte("1\n"), 0o644); err != nil {
		return false, fmt.Errorf("内核未开启转发，且写入 %s 失败: %w", ipForwardPath, err)
	}
	return true, nil
}

// ensureSystemForwardLocked 处理「系统转发链策略为丢弃」的情况。
//
// 装过 Docker 的机器上，FORWARD 链的策略常常被改成 drop。此时本应用独立表里的
// 放行规则**也会被丢弃**（drop 是终局判定），必须往系统链里插一条放行。
//
// 这条规则严格限定源地址为本应用的隧道网段，所以：
//   - NAS 自身流量的源地址是局域网地址，匹配不到；
//   - 不会给任何其它来源的转发流量增加可达性。
//
// 规则带 UserData 标记，关闭开关时按标记精确删除，绝不误删系统自己的规则。
func (b *linuxBackend) ensureSystemForwardLocked(c *nftables.Conn, plan NATPlan) error {
	tables, err := c.ListTables()
	if err != nil {
		return nil // 读不到系统表就不额外处理，也不阻断内网访问本身
	}
	added := false
	for _, t := range tables {
		if t.Family != nftables.TableFamilyIPv4 && t.Family != nftables.TableFamilyINet {
			continue
		}
		ch, err := c.ListChain(t, "FORWARD")
		if err != nil || ch == nil {
			continue
		}
		ch.Table = t
		if ch.Hooknum == nil || *ch.Hooknum != *nftables.ChainHookForward {
			continue
		}
		if ch.Policy == nil || *ch.Policy != nftables.ChainPolicyDrop {
			continue // 策略不是丢弃，无需额外放行
		}
		for _, src := range plan.Sources {
			n, err := parseIPNet(src)
			if err != nil {
				continue
			}
			out := matchSrcIPv4(n)
			if len(out) == 0 {
				continue
			}
			// 出方向：插到链首，确保在系统的丢弃逻辑之前生效
			c.InsertRule(&nftables.Rule{
				Table:    t,
				Chain:    ch,
				Exprs:    append(append([]expr.Any{}, out...), &expr.Verdict{Kind: expr.VerdictAccept}),
				UserData: natMarker,
			})
			// 回程方向：家里内网 → 设备。少了它，回包会被系统链丢掉。
			for _, wan := range plan.WANs {
				back := matchIIfName(wan)
				back = append(back, matchDstIPv4(n)...)
				c.InsertRule(&nftables.Rule{
					Table:    t,
					Chain:    ch,
					Exprs:    append(back, &expr.Verdict{Kind: expr.VerdictAccept}),
					UserData: natMarker,
				})
			}
			added = true
		}
	}
	if !added {
		return nil
	}
	return c.Flush()
}

// clearNATLocked 撤销本应用创建的全部内网访问痕迹：
// 专用表整表删除 + 系统转发链里带标记的放行规则。
// 返回是否真的删除过内容。
func (b *linuxBackend) clearNATLocked() bool {
	removed := false
	if n, err := b.removeSystemForwardRules(); err == nil && n > 0 {
		removed = true
	}
	if ok, err := b.removeNATTable(); err == nil && ok {
		removed = true
	}
	return removed
}

// removeNATTable 删除本应用专用表（连带其中所有链与规则）。
func (b *linuxBackend) removeNATTable() (bool, error) {
	c, err := nftConn()
	if err != nil {
		return false, err
	}
	t, err := findNATTable(c)
	if err != nil {
		return false, err
	}
	if t == nil {
		return false, nil
	}
	c.DelTable(t)
	if err := c.Flush(); err != nil {
		return false, err
	}
	return true, nil
}

// removeSystemForwardRules 删除系统转发链里由本应用插入的放行规则（按 UserData 标记识别）。
func (b *linuxBackend) removeSystemForwardRules() (int, error) {
	c, err := nftConn()
	if err != nil {
		return 0, err
	}
	tables, err := c.ListTables()
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, t := range tables {
		if t.Family != nftables.TableFamilyIPv4 && t.Family != nftables.TableFamilyINet {
			continue
		}
		ch, err := c.ListChain(t, "FORWARD")
		if err != nil || ch == nil {
			continue
		}
		rules, err := c.GetRules(t, ch)
		if err != nil {
			continue
		}
		for _, r := range rules {
			if !bytes.Equal(r.UserData, natMarker) {
				continue
			}
			if err := c.DelRule(r); err != nil {
				continue
			}
			removed++
		}
	}
	if removed > 0 {
		if err := c.Flush(); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// NATStatus 返回内网访问规则的实际状态。
func (b *linuxBackend) NATStatus() model.NATStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.natStatusLocked()
}

// systemForwardPolicyDropLocked 判断系统的转发链是否会把本应用的转发流量丢掉。
// 装过 Docker 的机器上 FORWARD 策略常常是 drop。
func (b *linuxBackend) systemForwardPolicyDropLocked() bool {
	c, err := nftConn()
	if err != nil {
		return false
	}
	tables, err := c.ListTables()
	if err != nil {
		return false
	}
	for _, t := range tables {
		if t.Family != nftables.TableFamilyIPv4 && t.Family != nftables.TableFamilyINet {
			continue
		}
		ch, err := c.ListChain(t, "FORWARD")
		if err != nil || ch == nil {
			continue
		}
		if ch.Hooknum != nil && *ch.Hooknum == *nftables.ChainHookForward &&
			ch.Policy != nil && *ch.Policy == nftables.ChainPolicyDrop {
			return true
		}
	}
	return false
}

// natStatusLocked 汇总专用表的当前状态与逐项自检结果。
func (b *linuxBackend) natStatusLocked() model.NATStatus {
	st := model.NATStatus{
		Sources:              b.state.NATSources(),
		WANs:                 b.state.NATWANs(),
		IPForward:            ipForwardEnabled(),
		IPForwardEnabledByUs: b.state.IPForwardByUs(),
		IsolateNets:          b.state.IsolateNets(),
		SiteNATDevs:          b.state.NATSiteDevs(),
		SiteNATSubnets:       b.state.NATSiteSubnets(),
	}
	if st.Sources == nil {
		st.Sources = []string{}
	}
	if st.WANs == nil {
		st.WANs = []string{}
	}
	if st.IsolateNets == nil {
		st.IsolateNets = []string{}
	}
	if st.SiteNATDevs == nil {
		st.SiteNATDevs = []string{}
	}
	if st.SiteNATSubnets == nil {
		st.SiteNATSubnets = []string{}
	}

	notes := []string{}
	// 两类规则分别核对。「期望有规则」以状态里记录的实际生效内容为准，
	// 而不是只看指纹：只开了隔离时指纹也非空，但此时内核里本来就没有
	// postrouting 规则，用指纹判断会得出「转发规则不存在」的错误结论。
	if len(st.WANs) > 0 {
		rules, err := b.natRuleCount()
		switch {
		case err != nil:
			notes = append(notes, "无法读取转发规则状态："+err.Error())
		case rules == 0:
			notes = append(notes, "转发规则不存在（可能被其它工具清理过），修改任意连接或重新打开开关即可恢复")
		default:
			st.Active = true
		}
	}
	if len(st.IsolateNets) > 0 {
		rules, err := b.isoRuleCount()
		switch {
		case err != nil:
			notes = append(notes, "无法读取设备间隔离规则状态："+err.Error())
		case rules == 0:
			notes = append(notes, "设备间隔离规则不存在（可能被其它工具清理过），修改任意连接或重新打开开关即可恢复")
		default:
			st.IsolateActive = true
			st.IsolateRules = rules
		}
	}
	// 站点间源地址改写：与上面两类同样核对内核里是否真的还在。
	if len(st.SiteNATDevs) > 0 {
		rules, err := b.siteMasqRuleCount()
		switch {
		case err != nil:
			notes = append(notes, "无法读取站点间改写规则状态："+err.Error())
		case rules == 0:
			notes = append(notes, "站点间流量改写规则不存在（可能被其它工具清理过），修改任意连接或重新打开开关即可恢复")
		}
	}
	st.Note = strings.Join(notes, "；")
	st.Checks = b.natChecksLocked(st)
	return st
}

// rulesPresent 判断专用表里的规则是否与决策相符（可能被其它工具清理过）。
//
// 两类规则分别核对：内网访问写在 postrouting 链，设备隔离写在 forward 链。
// 只核对其中一类的话，「隔离开着、内网访问关着」这种组合会被误判成规则丢失，
// 于是每轮收敛都重建一次规则 —— 规则抖动正是之前花力气消除的问题。
func (b *linuxBackend) rulesPresent(plan NATPlan) bool {
	if plan.Enable {
		if n, err := b.natRuleCount(); err != nil || n == 0 {
			return false
		}
	}
	if plan.Isolate {
		if n, err := b.isoRuleCount(); err != nil || n == 0 {
			return false
		}
	}
	// 按设备的内网访问规则：有则必须能数到（同样可能被别的工具清理掉）。
	// 它们不带「丢弃」语义（白名单就是 accept），因此按标记数，而不是按判定类型数。
	if len(plan.PeerAllow) > 0 || len(plan.PeerDeny) > 0 {
		if n, err := b.aclRuleCount(); err != nil || n == 0 {
			return false
		}
	}
	// 站点间源地址改写同样写在 postrouting 链上，但带自己的标记：
	// 与出口网卡改写规则共用标记的话，两者会互相冒充，判定就不准了。
	if len(plan.SiteMasq) > 0 {
		if n, err := b.siteMasqRuleCount(); err != nil || n == 0 {
			return false
		}
	}
	return true
}

// siteMasqRuleCount 返回源地址改写链上带「站点间改写」标记的规则条数。
func (b *linuxBackend) siteMasqRuleCount() (int, error) {
	c, err := nftConn()
	if err != nil {
		return 0, err
	}
	t, err := findNATTable(c)
	if err != nil || t == nil {
		return 0, err
	}
	ch, err := c.ListChain(t, natPostChain)
	if err != nil || ch == nil {
		return 0, err
	}
	rules, err := c.GetRules(t, ch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		if bytes.Equal(r.UserData, natMarkerSite) {
			n++
		}
	}
	return n, nil
}

// aclRuleCount 返回转发链里带 acl 标记的规则条数（按设备的内网访问规则）。
func (b *linuxBackend) aclRuleCount() (int, error) {
	c, err := nftConn()
	if err != nil {
		return 0, err
	}
	t, err := findNATTable(c)
	if err != nil || t == nil {
		return 0, err
	}
	ch, err := c.ListChain(t, natForwardChain)
	if err != nil || ch == nil {
		return 0, err
	}
	rules, err := c.GetRules(t, ch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		if string(r.UserData) == string(natMarkerACL) {
			n++
		}
	}
	return n, nil
}

// isoRuleCount 返回专用表转发链里「丢弃」类规则的条数，
// 用来确认隔离规则确实落到内核里了（而不是只看表存不存在）。
func (b *linuxBackend) isoRuleCount() (int, error) {
	c, err := nftConn()
	if err != nil {
		return 0, err
	}
	t, err := findNATTable(c)
	if err != nil || t == nil {
		return 0, err
	}
	ch, err := c.ListChain(t, natForwardChain)
	if err != nil || ch == nil {
		return 0, err
	}
	rules, err := c.GetRules(t, ch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		for _, e := range r.Exprs {
			if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictDrop {
				n++
				break
			}
		}
	}
	return n, nil
}

// natRuleCount 返回专用表里「出口网卡源地址改写」规则的条数，用于确认规则确实落到内核里了。
//
// 按标记数而不是按链上总条数：站点间改写同样写在 postrouting 链上，
// 用总条数判断的话，出口改写规则其实丢了也会因为站点规则还在而报「正常」。
func (b *linuxBackend) natRuleCount() (int, error) {
	c, err := nftConn()
	if err != nil {
		return 0, err
	}
	t, err := findNATTable(c)
	if err != nil || t == nil {
		return 0, err
	}
	ch, err := c.ListChain(t, natPostChain)
	if err != nil || ch == nil {
		return 0, err
	}
	rules, err := c.GetRules(t, ch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range rules {
		if bytes.Equal(r.UserData, natMarker) {
			n++
		}
	}
	return n, nil
}

// natChecksLocked 生成内网访问链路与设备间隔离的自检清单。
//
// 用户看到的现象只有两个（设备连上了但访问不了家里其它设备 / 设备之间还能互访），
// 但成因分好几层：规则没下发 / 内核转发关了 / 系统转发链拦了 / 出口网卡没认出来。
// 逐项列出来，用户就不必靠猜，也能直接告诉我们是哪一层出问题。
//
// 入参是已查好的状态（含内网访问与隔离两侧的事实），避免在这里重复读内核。
func (b *linuxBackend) natChecksLocked(st model.NATStatus) []model.NATCheck {
	checks := []model.NATCheck{}

	requested := b.state.NATSwitchOn()
	blocked := b.state.NATBlockedReason()
	wanted := len(st.WANs) > 0 // 内网访问规则此前是否已下发过
	active := st.Active

	// ① 转发规则
	switch {
	case !requested:
		checks = append(checks, model.NATCheck{
			Key: "rules", Label: "转发规则", OK: false,
			Detail: "尚未下发：没有已启用且打开了「内网访问」开关的连接",
			Fix:    "到「我的连接」把连接的「内网访问」开关打开",
		})
	case !wanted:
		// 开关确实开着，但条件不满足。这里必须如实说出原因：
		// 否则用户会以为「开关没打开」，反复去检查一个其实已经打开的开关。
		detail := "开关已打开，但规则未能下发"
		if blocked != "" {
			detail = "开关已打开，但规则未能下发：" + blocked
		}
		checks = append(checks, model.NATCheck{
			Key: "rules", Label: "转发规则", OK: false,
			Detail: detail,
			Fix:    "按上面的原因处理后本应用每 10 秒会自动重试，也可点「立即应用」马上重试一次",
		})
	case active:
		// 顺带说明「设备经这条连接上网也由同一条规则转发」：两者共用同一条
		// 转发放行与源地址改写，用户看到这一项正常却上不了外网时，
		// 才知道该往 DNS / 设备侧查，而不是继续怀疑转发规则。
		checks = append(checks, model.NATCheck{
			Key: "rules", Label: "转发规则", OK: true,
			Detail: fmt.Sprintf("已下发：%s → 出口 %s（已做源地址改写）；"+
				"使用「在外上网也走家里」的设备，上网流量同样由这条规则转发",
				strings.Join(st.Sources, "、"), strings.Join(st.WANs, "、")),
		})
	default:
		checks = append(checks, model.NATCheck{
			Key: "rules", Label: "转发规则", OK: false,
			Detail: "规则内容与期望一致但内核里查不到（可能被其它工具清理过）",
			Fix:    "把该连接的开关关掉再打开，或点「立即应用」重建规则",
		})
	}

	// ② 内核转发开关（最容易被忽略的一层）
	if ipForwardEnabled() {
		checks = append(checks, model.NATCheck{
			Key: "ip_forward", Label: "内核转发", OK: true,
			Detail: "已开启（net.ipv4.ip_forward=1）",
		})
	} else {
		checks = append(checks, model.NATCheck{
			Key: "ip_forward", Label: "内核转发", OK: false,
			Detail: "未开启（net.ipv4.ip_forward=0）：数据包在进入转发规则之前就被内核丢弃，规则写得再对也没用",
			Fix:    "打开内网访问开关时本应用会自动开启；若始终失败请查看 agent 日志",
		})
	}

	// ③ 系统转发链策略
	if b.systemForwardPolicyDropLocked() {
		checks = append(checks, model.NATCheck{
			Key: "forward_policy", Label: "系统转发链", OK: true,
			Detail: "策略为「丢弃」（装过 Docker 的机器常见），本应用已为隧道网段单独放行了出入两个方向",
		})
	} else {
		checks = append(checks, model.NATCheck{
			Key: "forward_policy", Label: "系统转发链", OK: true,
			Detail: "策略为「放行」，无需额外处理",
		})
	}

	// ④ 出口网卡：只要开关是打开的就要给个明确结论，
	//    让用户能直接和 `ip route show default` 的输出对上。
	if len(st.WANs) > 0 {
		checks = append(checks, model.NATCheck{
			Key: "wan", Label: "出口网卡", OK: true,
			Detail: fmt.Sprintf("经 %s 转发到局域网", strings.Join(st.WANs, "、")),
		})
	} else if requested {
		live, reason := b.wanInterfacesLocked()
		if len(live) > 0 {
			checks = append(checks, model.NATCheck{
				Key: "wan", Label: "出口网卡", OK: true,
				Detail: fmt.Sprintf("已探测到 %s（转发规则尚未下发）", strings.Join(live, "、")),
			})
		} else {
			checks = append(checks, model.NATCheck{
				Key: "wan", Label: "出口网卡", OK: false,
				Detail: reason,
				Fix: "在 NAS 上执行 ip route show default 查看默认路由；" +
					"若确实没有默认网关，请到系统网络设置里补上后重试",
			})
		}
	}

	// ⑤ 设备间隔离：只在开关打开时展示，避免没用到这项功能的用户
	//    被一条「未启用」的条目干扰。
	if b.state.IsolateSwitchOn() {
		switch {
		case len(st.IsolateNets) == 0:
			reason := b.state.IsolateBlockedReason()
			if reason == "" {
				reason = "规则尚未下发"
			}
			checks = append(checks, model.NATCheck{
				Key: "isolate", Label: "设备间隔离", OK: false,
				Detail: "开关已打开，但隔离规则未生效：" + reason,
				Fix: "确认连接的「本机专用地址」是 IPv4 网段（目前只支持 IPv4）；" +
					"本应用每 10 秒会自动重试，也可点「立即应用」马上重试一次",
			})
		case !st.IsolateActive:
			checks = append(checks, model.NATCheck{
				Key: "isolate", Label: "设备间隔离", OK: false,
				Detail: "隔离规则内容与期望一致但内核里查不到（可能被其它工具清理过）",
				Fix:    "把该连接的「设备间隔离」开关关掉再打开，或点「立即应用」重建规则",
			})
		default:
			checks = append(checks, model.NATCheck{
				Key: "isolate", Label: "设备间隔离", OK: true,
				Detail: fmt.Sprintf("已隔离 %s：这些连接里的设备之间不能互访，但仍可访问 NAS 与内网（共 %d 条阻断规则）",
					strings.Join(st.IsolateNets, "、"), st.IsolateRules),
			})
		}
	}

	// ⑥ 站点间改写：只在真的做了改写时展示。设备连上来之后能访问另一台 NAS 的内网，
	//    靠的就是这一步；它生效了却不说明的话，用户不知道「为什么能通」，出问题时也无从下手。
	if len(st.SiteNATDevs) > 0 {
		rules, err := b.siteMasqRuleCount()
		switch {
		case err != nil:
			checks = append(checks, model.NATCheck{
				Key: "site_nat", Label: "站点间改写", OK: false,
				Detail: "无法读取站点间改写规则状态：" + err.Error(),
				Fix:    "本应用每 10 秒会自动重试，也可点「立即应用」重建规则",
			})
		case rules == 0:
			checks = append(checks, model.NATCheck{
				Key: "site_nat", Label: "站点间改写", OK: false,
				Detail: "规则内容与期望一致但内核里查不到（可能被其它工具清理过）",
				Fix:    "点「立即应用」重建规则；若反复出现请反馈此问题",
			})
		default:
			checks = append(checks, model.NATCheck{
				Key: "site_nat", Label: "站点间改写", OK: true,
				Detail: fmt.Sprintf("已为经 %s 访问对端内网 %s 的流量改写源地址：连上隧道的设备可直接访问对端内网",
					strings.Join(st.SiteNATDevs, "、"), strings.Join(st.SiteNATSubnets, "、")),
			})
		}
	}
	return checks
}
