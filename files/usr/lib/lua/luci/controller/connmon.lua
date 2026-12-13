-- ConnMon: live device monitor + per-session connection records for QSDK LuCI
-- Reads /proc/net/nf_conntrack (nf_conntrack_acct=1). No kernel module needed.
module("luci.controller.connmon", package.seeall)

local SNAPSHOT = "/tmp/connmon.snapshot"
local DEVFILE  = "/tmp/connmon.devices"
local DNS_LOG  = "/tmp/dnsmasq-query.log"
local MAX_HIST = 100
local OFFLINE_GRACE = 15
local ACTIVE_WINDOW = 15
local WIFI_MAC_TTL = 3600
local DNS_MAP_TTL  = 604800   -- 域名映射保留 7 天
local DNS_MAP_MAX  = 2000
local DNS_LOG_MAX  = 1048576  -- 查询日志超过 1MB 时截断
local DOM_TTL      = 86400    -- 客户端查询域名保留 1 天

function index()
	entry({"admin", "status", "connmon"}, template("connmon"), _("连接信息"), 90)
	entry({"admin", "status", "connmon", "api"}, call("act_api")).leaf = true
end

local LAN_SUBNETS = {}

local function ip2num(ip)
	local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	return tonumber(a) * 16777216 + tonumber(b) * 65536 + tonumber(c) * 256 + tonumber(d)
end

local function refresh_lan_subnets()
	LAN_SUBNETS = {}
	local p = io.popen("ip -4 addr show dev br-lan 2>/dev/null")
	if p then
		for line in p:lines() do
			local ip, bits = line:match("inet%s+(%d+%.%d+%.%d+%.%d+)/(%d+)")
			if ip and bits then
				LAN_SUBNETS[#LAN_SUBNETS+1] = { ip = ip, bits = tonumber(bits) }
			end
		end
		p:close()
	end
end

local function is_lan(ip)
	if not ip then return false end
	if #LAN_SUBNETS == 0 then return false end
	local n = ip2num(ip)
	if not n then return false end
	for _, s in ipairs(LAN_SUBNETS) do
		local sn = ip2num(s.ip)
		if sn then
			local shift = 32 - s.bits
			if math.floor(n / 2^shift) == math.floor(sn / 2^shift) then return true end
		end
	end
	return false
end

local function load_json_file(path, default)
	local json = require("luci.jsonc")
	local f = io.open(path, "r")
	if not f then return default end
	local txt = f:read("*a"); f:close()
	local ok, d = pcall(json.parse, txt)
	if ok and type(d) == "table" then return d end
	return default
end

local function save_json_file(path, data)
	local json = require("luci.jsonc")
	local f = io.open(path, "w")
	if not f then return end
	f:write(json.stringify(data))
	f:close()
end

-- 从 dnsmasq 查询日志构建 IPv4 -> 域名映射，并持久化到 st.dnsmap
local function update_dns_map(st, now)
	st.dnsmap = st.dnsmap or {}
	st.client_doms = st.client_doms or {}
	local f = io.open(DNS_LOG, "r")
	local cur = {}
	if f then
		local sz = f:seek("end")
		f:seek("set", 0)
		for line in f:lines() do
			-- reply <domain> is <ipv4>
			local domain, ip = line:match("reply%s+(%S+)%s+is%s+(%d+%.%d+%.%d+%.%d+)%s*$")
			if domain and ip and not domain:find("in%-addr%.arpa", 1, true) then
				domain = domain:gsub("%.$", "")
				st.dnsmap[ip] = { d = domain, t = now }
			end
			-- query[A] <domain> from <client-ip>  (按客户端统计访问过的域名)
			local qd, qc = line:match("query%[A+%]%s+(%S+)%s+from%s+(%d+%.%d+%.%d+%.%d+)")
			if qd and qc and not qd:find("in%-addr%.arpa", 1, true) and not qc:match("^127%.") then
				qd = qd:gsub("%.$", "")
				cur[qc] = cur[qc] or {}
				cur[qc][qd] = (cur[qc][qd] or 0) + 1
			end
		end
		f:close()
		if sz and sz > DNS_LOG_MAX then
			local w = io.open(DNS_LOG, "w")
			if w then w:close() end
		end
	end
	-- 合并本轮查询统计到 st.client_doms（幂等：日志全量读，取峰值不累加）
	for c, doms in pairs(cur) do
		st.client_doms[c] = st.client_doms[c] or {}
		for d, n in pairs(doms) do
			local v = st.client_doms[c][d]
			if not v or n > (tonumber(v.n) or 0) then
				st.client_doms[c][d] = { n = n, t = now }
			else
				v.t = now
			end
		end
	end
	-- 清理过期客户端域名
	for c, doms in pairs(st.client_doms) do
		local alive = 0
		for d, v in pairs(doms) do
			if now - (tonumber(v.t) or 0) > DOM_TTL then doms[d] = nil
			else alive = alive + 1 end
		end
		if alive == 0 then st.client_doms[c] = nil end
	end
	local cnt = 0
	for ip, v in pairs(st.dnsmap) do
		if now - (tonumber(v.t) or 0) > DNS_MAP_TTL then st.dnsmap[ip] = nil
		else cnt = cnt + 1 end
	end
	if cnt > DNS_MAP_MAX then
		local old_ip, old_t = nil, nil
		while cnt > DNS_MAP_MAX do
			old_ip, old_t = nil, nil
			for ip, v in pairs(st.dnsmap) do
				local t = tonumber(v.t) or 0
				if old_t == nil or t < old_t then old_t, old_ip = t, ip end
			end
			if not old_ip then break end
			st.dnsmap[old_ip] = nil
			cnt = cnt - 1
		end
	end
end

local function load_local_ips()
	local ips = {}
	local p = io.popen("ip -4 addr show 2>/dev/null")
	if p then
		for line in p:lines() do
			local ip = line:match("inet%s+(%d+%.%d+%.%d+%.%d+)")
			if ip then ips[ip] = true end
		end
		p:close()
	end
	return ips
end

local function get_wan_dev()
	local p = io.popen("ip -4 route 2>/dev/null")
	local dev
	if p then
		for line in p:lines() do
			if line:match("^default") then
				dev = line:match("dev%s+(%S+)")
				break
			end
		end
		p:close()
	end
	return dev or "eth1"
end

local function read_iface_bytes(name)
	local f = io.open("/proc/net/dev", "r")
	if not f then return nil end
	for line in f:lines() do
		local ifname, rest = line:match("^%s*(%S+):%s*(.-)%s*$")
		if ifname == name then
			local n, rx, tx = 0, nil, nil
			for v in rest:gmatch("%S+") do
				n = n + 1
				if n == 1 then rx = tonumber(v) end
				if n == 9 then tx = tonumber(v) end
			end
			f:close()
			return rx, tx
		end
	end
	f:close()
	return nil
end

local function update_today_traffic(st, date)
	if st.date ~= date then
		st.date = date
		st.base_rx, st.base_tx = nil, nil
	end
	local rx, tx = read_iface_bytes(get_wan_dev())
	if rx and tx then
		if not st.base_rx or not st.base_tx or rx < st.base_rx or tx < st.base_tx then
			st.base_rx, st.base_tx = rx, tx
		end
		st.today_down = math.max(0, rx - st.base_rx)
		st.today_up = math.max(0, tx - st.base_tx)
	end
end

-- 取累计流量最大的域名及其字节
local function top_domain_of(d)
	local name, bytes = "", 0
	for dm, b in pairs((d and d.domain_bytes) or {}) do
		if tonumber(b) > bytes then bytes = tonumber(b); name = dm end
	end
	return name, bytes
end

-- 结束一次会话并写入连接记录
-- 取某客户端近期查询次数最多的域名（IP 反查失败时的兜底）
local function top_client_domain(st, ip)
	local doms = st.client_doms and st.client_doms[ip]
	if not doms then return "" end
	local best, name = 0, ""
	for d, v in pairs(doms) do
		if (tonumber(v.n) or 0) > best then best = tonumber(v.n); name = d end
	end
	return name
end

local function finalize_session(st, ip, d)
	st.history = st.history or {}
	local rec = {
		ip = ip, cn = d.cn or "", mac = d.mac or "", conn = d.conn or "有线",
		start = tonumber(d.first) or 0,
		ending = tonumber(d.disc) or tonumber(d.last) or 0,
		up = tonumber(d.sup) or 0, down = tonumber(d.sdown) or 0,
		top_ip = "", top_bytes = 0, top_domain = ""
	}
	-- 去重：同一会话只归档一次
	for _, r in ipairs(st.history) do
		if r.ip == ip and r.start == rec.start and r.ending == rec.ending then return end
	end
	local best = 0
	for peer, bytes in pairs(d.peer_bytes or {}) do
		if tonumber(bytes) > best then best = tonumber(bytes); rec.top_ip = peer end
	end
	rec.top_bytes = best
	rec.top_domain = top_domain_of(d)
	table.insert(st.history, 1, rec)
	while #st.history > MAX_HIST do table.remove(st.history) end
end

local function session_record(d, ip, live)
	local top_ip, top_bytes = "", 0
	for peer, bytes in pairs(d.peer_bytes or {}) do
		if tonumber(bytes) > top_bytes then top_bytes = tonumber(bytes); top_ip = peer end
	end
	return {
		ip = ip, cn = d.cn or "", mac = d.mac or "", conn = d.conn or "有线",
		start = tonumber(d.first) or 0,
		ending = live and 0 or (tonumber(d.disc) or 0),
		up = tonumber(d.sup) or 0, down = tonumber(d.sdown) or 0,
		top_ip = top_ip, top_bytes = top_bytes,
		top_domain = top_domain_of(d),
		online = live and 1 or 0
	}
end

function act_api()
	local now  = os.time()
	local date = os.date("%Y-%m-%d", now)
	refresh_lan_subnets()

	local prev = load_json_file(SNAPSHOT, { t = 0, conns = {} })
	prev.conns = prev.conns or {}
	local dt = now - (tonumber(prev.t) or 0)
	if dt < 1 then dt = 1 end

	local st = load_json_file(DEVFILE, { date = "", devs = {}, history = {}, wifi_macs = {} })
	st.devs = st.devs or {}
	st.history = st.history or {}
	st.wifi_macs = st.wifi_macs or {}
	update_today_traffic(st, date)
	update_dns_map(st, now)

	-- 记忆已知 WiFi MAC（设备断开后仍保留，防止残留流量把它误判为有线重连）
	for mac, ts in pairs(st.wifi_macs) do
		if now - (tonumber(ts) or 0) > WIFI_MAC_TTL then st.wifi_macs[mac] = nil end
	end

	local names, leases = {}, {}
	local f = io.open("/tmp/dhcp.leases", "r")
	if f then
		for line in f:lines() do
			local exp, mac, ip, host = line:match("^(%d+)%s+(%S+)%s+(%S+)%s+(%S+)")
			if exp and mac and ip and ip:match("^%d+%.%d+%.%d+%.%d+$") then
				leases[ip] = { mac = mac, name = (host ~= "*" and host or ""), exp = tonumber(exp) or 0 }
				if host and host ~= "*" and host ~= "" then names[ip] = host end
			end
		end
		f:close()
	end

	local local_ips = load_local_ips()
	local rows, dev_interval, flow_active = {}, {}, {}
	local peer_totals, domain_totals = {}, {}
	local total_up, total_down = 0, 0

	local fp = io.open("/proc/net/nf_conntrack", "r")
	if fp then
		for line in fp:lines() do
			local proto = line:match("^%S+%s+%d+%s+(%a+)")
			local src, dst, sport, dport, pk1, by1 =
				line:match("src=(%S+)%s+dst=(%S+)%s+sport=(%d+)%s+dport=(%d+)%s+packets=(%d+)%s+bytes=(%d+)")
			if proto and src and by1 then
				local tail = line:match("bytes=%d+%s+(.*)$") or ""
				local s2, d2, sp2, dp2, pk2, by2 =
					tail:match("src=(%S+)%s+dst=(%S+)%s+sport=(%d+)%s+dport=(%d+)%s+packets=(%d+)%s+bytes=(%d+)")
				local client, peer_ip, peer_port, up, down
				if is_lan(src) and not local_ips[src] then
					client, peer_ip, peer_port = src, dst, dport
					up, down = tonumber(by1) or 0, tonumber(by2) or 0
				elseif is_lan(dst) and not local_ips[dst] then
					client, peer_ip, peer_port = dst, src, sport
					up, down = tonumber(by2) or 0, tonumber(by1) or 0
				else
					client = nil
				end
				if client then
					local key = proto .. "|" .. src .. ":" .. sport .. "|" .. dst .. ":" .. dport
					local pu = prev.conns[key]
					local du, dd = 0, 0
					if pu then
						du = up - (tonumber(pu.up) or 0)
						dd = down - (tonumber(pu.down) or 0)
						if du < 0 then du = 0 end
						if dd < 0 then dd = 0 end
					end
					if du > 0 or dd > 0 then flow_active[client] = true end
					local upr, downr = math.floor(du / dt), math.floor(dd / dt)
					total_up = total_up + upr
					total_down = total_down + downr

					local di = dev_interval[client]
					if not di then di = { up = 0, down = 0 }; dev_interval[client] = di end
					di.up = di.up + du
					di.down = di.down + dd

					-- 会话内按目标 IP 记录累计用量最大值（IP 口径，作为副标题保留）
					local total = up + down
					peer_totals[client] = peer_totals[client] or {}
					if total > (tonumber(peer_totals[client][peer_ip]) or 0) then
						peer_totals[client][peer_ip] = total
					end
					-- 按域名聚合：用 DNS 映射把 peer IP 反查成域名，同一域名的多个 IP 增量流量累加
					local dm = st.dnsmap[peer_ip]
					if dm and dm.d and dm.d ~= "" then
						domain_totals[client] = domain_totals[client] or {}
						domain_totals[client][dm.d] = (tonumber(domain_totals[client][dm.d]) or 0) + du + dd
					end

					rows[#rows+1] = {
						_k = key, _up = up, _down = down,
						c = client, p = peer_ip .. ":" .. peer_port
					}
				end
			end
		end
		fp:close()
	end

	-- WiFi 真实关联：ath0=2.4Gwifi，ath1=5Gwifi
	local mac_band = {}
	for dev, label in pairs({ ath0 = "2.4Gwifi", ath1 = "5Gwifi" }) do
		local wp = io.popen("wlanconfig " .. dev .. " list sta 2>/dev/null | grep -oE '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}'")
		if wp then
			for mac in wp:lines() do mac_band[mac:lower()] = label end
			wp:close()
		end
	end

	local assoc, active = {}, {}
	for ip, l in pairs(leases) do
		if is_lan(ip) and not local_ips[ip] then
			local mac = (l.mac or ""):lower()
			local band = mac_band[mac]
			if band then
				assoc[ip] = band
				active[ip] = true
				st.wifi_macs[mac] = now
			elseif not st.wifi_macs[mac] and flow_active[ip] then
				active[ip] = true
			end
		end
	end
	for ip in pairs(flow_active) do
		if is_lan(ip) and not local_ips[ip] and not leases[ip] and not active[ip] then
			local d = st.devs[ip]
			local mac = (d and d.mac and d.mac:lower()) or ""
			if not st.wifi_macs[mac] then active[ip] = true end
		end
	end

	-- 更新在线设备（设备列表只保留在线设备）
	for ip in pairs(active) do
		local d = st.devs[ip]
		local di = dev_interval[ip] or { up = 0, down = 0 }
		if not d then
			d = { first = now, last = now, online = true, disc = 0,
			      sup = 0, sdown = 0, act = 0, peer_bytes = {}, domain_bytes = {} }
			st.devs[ip] = d
		else
			if not d.online then
				d.first = now
				d.sup, d.sdown = 0, 0
				d.peer_bytes = {}
				d.domain_bytes = {}
				d.disc = 0
				d.online = true
			end
			d.last = now
		end
		d.peer_bytes = d.peer_bytes or {}
		d.domain_bytes = d.domain_bytes or {}
		local pt = peer_totals[ip]
		if pt then
			for peer, bytes in pairs(pt) do
				if bytes > (tonumber(d.peer_bytes[peer]) or 0) then d.peer_bytes[peer] = bytes end
			end
		end
		local dtot = domain_totals[ip]
		if dtot then
			for dm, bytes in pairs(dtot) do
				d.domain_bytes[dm] = (tonumber(d.domain_bytes[dm]) or 0) + bytes
			end
		end
		if assoc[ip] then d.conn = assoc[ip]
		elseif not d.conn then d.conn = "有线" end
		d.sup = (tonumber(d.sup) or 0) + di.up
		d.sdown = (tonumber(d.sdown) or 0) + di.down
		if di.up > 0 or di.down > 0 then d.act = now end
		local l = leases[ip]
		if l then
			d.mac = l.mac
			if l.name ~= "" then d.cn = l.name end
			local mac = (l.mac or ""):lower()
			if assoc[ip] and mac ~= "" then st.wifi_macs[mac] = now end
		end
		if not d.cn and names[ip] then d.cn = names[ip] end
	end

	-- 离线设备：写入连接记录后从设备列表移除
	for ip, d in pairs(st.devs) do
		if not active[ip] then
			local stale = now - (tonumber(d.last) or now) >= OFFLINE_GRACE
			if d.online and stale then
				d.online = false
				d.disc = tonumber(d.last) or now
			end
			if not d.online then
				finalize_session(st, ip, d)
				st.devs[ip] = nil
			end
		end
	end

	-- 设备数上限：移除最久未活动的在线设备
	-- 设备列表不限制数量：在线设备全部保留

	local clist = {}
	for ip, d in pairs(st.devs) do
		local di = dev_interval[ip] or { up = 0, down = 0 }
		clist[#clist+1] = {
			ip = ip, cn = d.cn or "", mac = d.mac or "", conn = d.conn or "有线",
			dur = now - (tonumber(d.first) or now),
			sr = math.floor((tonumber(di.down) or 0) / dt),
			su = math.floor((tonumber(di.up) or 0) / dt),
			sup = tonumber(d.sup) or 0, sdown = tonumber(d.sdown) or 0
		}
	end
	table.sort(clist, function(a, b) return (a.sup + a.sdown) > (b.sup + b.sdown) end)

	local records = {}
	for ip, d in pairs(st.devs) do records[#records+1] = session_record(d, ip, true) end
	for _, r in ipairs(st.history) do
		records[#records+1] = {
			ip = r.ip, cn = r.cn, mac = r.mac, conn = r.conn,
			start = r.start, ending = r.ending,
			up = r.up, down = r.down,
			top_ip = r.top_ip, top_bytes = r.top_bytes,
			top_domain = r.top_domain or "", online = 0
		}
	end
	table.sort(records, function(a, b)
		local sa = (a.online == 1) and a.start or a.ending
		local sb = (b.online == 1) and b.start or b.ending
		return sa > sb
	end)
	-- 连接记录最多 100 条，超出删除最老的（排序后末尾即最老）
	while #records > MAX_HIST do table.remove(records) end

	-- top_domain 优先用会话内按域名聚合的结果；没有时回填 IP 映射，再没有则用该客户端查询过的域名
	for _, r in ipairs(records) do
		if not r.top_domain or r.top_domain == "" then
			if r.top_ip and r.top_ip ~= "" then
				local m = st.dnsmap[r.top_ip]
				if m and m.d and m.d ~= "" then r.top_domain = m.d end
			end
			if (not r.top_domain or r.top_domain == "") and r.ip and r.ip ~= "" then
				r.top_domain = top_client_domain(st, r.ip)
			end
		end
	end

	local fresh, cnt = {}, 0
	for i = 1, #rows do
		local r = rows[i]
		fresh[r._k] = { up = r._up, down = r._down }
		cnt = cnt + 1
		if cnt >= 1000 then break end
	end
	save_json_file(SNAPSHOT, { t = now, conns = fresh })
	save_json_file(DEVFILE, st)

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		t = now, dt = dt,
		up = total_up, down = total_down,
		client_count = #clist,
		today_up = st.today_up or 0, today_down = st.today_down or 0,
		n = #records, records = records, clients = clist
	})
end
