#include "aghctl.h"
#include "constants.h"
#include "runtime.h"

#include <cctype>
#include <string>
#include <vector>

using std::string;
using std::to_string;
using std::vector;

namespace agh {
namespace {

constexpr const char* TETHER_UID = "1052";

bool runOk(const vector<string>& args) { return runProcess(args, {}, true) == 0; }

vector<string> iptArgs(const string& command) { return {command, "-w", "64"}; }

bool validUidToken(const string& token) {
  if (token.empty()) return false;

  const unsigned char first = static_cast<unsigned char>(token[0]);
  if (!std::isalnum(first) && first != '_') return false;

  for (const unsigned char c : token) {
    if (!std::isalnum(c) && c != '_' && c != '-') return false;
  }
  return true;
}

bool ruleExists(const string& command, const string& table, const string& chain,
                const vector<string>& match) {
  vector<string> args = iptArgs(command);
  args.insert(args.end(), {"-t", table, "-C", chain});
  args.insert(args.end(), match.begin(), match.end());
  return runOk(args);
}

bool insertRule(const string& command, const string& table, const string& chain, int position,
                const vector<string>& match) {
  vector<string> args = iptArgs(command);
  args.insert(args.end(), {"-t", table, "-I", chain, to_string(position)});
  args.insert(args.end(), match.begin(), match.end());
  return runOk(args);
}

bool ensureOutputJump(const string& command, const string& table, const string& chain) {
  vector<string> check = iptArgs(command);
  check.insert(check.end(), {"-t", table, "-C", "OUTPUT", "-j", chain});
  if (runOk(check)) return true;

  vector<string> insert = iptArgs(command);
  insert.insert(insert.end(), {"-t", table, "-I", "OUTPUT", "-j", chain});
  return runOk(insert);
}

void addUidBypass(const Config& cfg, const string& command, const string& table,
                  const string& chain, int position, bool include_tether) {
  vector<string> uids = cfg.ignore_uid_list;
  if (include_tether && cfg.bypass_tether_dns) uids.push_back(TETHER_UID);

  for (const string& uid : uids) {
    if (!validUidToken(uid)) {
      logMsg(cfg, "Warning: invalid uid '" + uid + "' in ignore_uid_list",
             "警告：ignore_uid_list 中的 '" + uid + "' 不是合法的 UID 或用户名");
      continue;
    }

    const vector<string> match = {"-m", "owner", "--uid-owner", uid, "-j", "RETURN"};
    if (ruleExists(command, table, chain, match)) continue;

    if (!insertRule(command, table, chain, position, match)) {
      logMsg(cfg, "Warning: failed to add DNS bypass for uid " + uid + " in " + chain,
             "警告：无法在 " + chain + " 中为 UID " + uid + " 添加 DNS 放行规则");
    }
  }
}

bool addCoreBypass(const Config& cfg, const string& command, const string& table,
                   const string& chain, int position) {
  // aghcore binds its own plain DNS upstream sockets (and bootstrap sockets)
  // to this source-port range.  Skipping it here prevents port-53 upstream
  // queries from being redirected back into the local DNS listener.
  const string range =
      to_string(UPSTREAM_BYPASS_SPORT_MIN) + ":" + to_string(UPSTREAM_BYPASS_SPORT_MAX);
  for (const char* protocol : {"udp", "tcp"}) {
    const vector<string> match = {"-p", protocol, "--sport", range, "-j", "RETURN"};
    if (ruleExists(command, table, chain, match)) continue;
    if (!insertRule(command, table, chain, position, match)) {
      logMsg(cfg,
             string("Warning: failed to add upstream source-port bypass for ") + protocol + " in " +
                 chain,
             string("警告：无法在 ") + chain + " 中添加上游源端口放行规则 (" + protocol + ")");
      return false;
    }
  }
  return true;
}

bool addRunBypass(const Config& cfg, const string& command, const string& table,
                  const string& chain, int position) {
  const vector<string> match = {"-m",          "owner",       "--uid-owner", cfg.run_user,
                                "--gid-owner", cfg.run_group, "-j",          "RETURN"};

  if (ruleExists(command, table, chain, match)) return true;
  return insertRule(command, table, chain, position, match);
}

bool checkIpv6NatSupport() {
  const string command = "ip6tables";

  vector<string> list = iptArgs(command);
  list.insert(list.end(), {"-t", "nat", "-L"});
  if (!runOk(list)) return false;

  const vector<string> test_rule = {"-t",      "nat",   "-A", "PREROUTING", "-p",        "tcp",
                                    "--dport", "65534", "-j", "REDIRECT",   "--to-port", "65534"};

  vector<string> add = iptArgs(command);
  add.insert(add.end(), test_rule.begin(), test_rule.end());
  if (!runOk(add)) return false;

  vector<string> del = iptArgs(command);
  del.insert(del.end(), {"-t", "nat", "-D", "PREROUTING", "-p", "tcp", "--dport", "65534", "-j",
                         "REDIRECT", "--to-port", "65534"});
  runOk(del);
  return true;
}

// ---------------------------------------------------------------- nat chains

bool enableIptablesChain(const Config& cfg, const string& command, const string& chain,
                         bool include_tether) {
  const string table = "nat";

  vector<string> list = iptArgs(command);
  list.insert(list.end(), {"-t", table, "-L", chain});
  if (runOk(list)) {
    logMsg(cfg, chain + " chain already exists", chain + " 链已经存在");

    if (!ensureOutputJump(command, table, chain)) return false;
    if (!addCoreBypass(cfg, command, table, chain, 1)) return false;

    addUidBypass(cfg, command, table, chain, 1, include_tether);
    return true;
  }

  logMsg(cfg, "Creating " + chain + " chain and adding rules", "创建 " + chain + " 链并添加规则");

  vector<string> create = iptArgs(command);
  create.insert(create.end(), {"-t", table, "-N", chain});
  if (!runOk(create)) return false;

  vector<string> adg = iptArgs(command);
  adg.insert(adg.end(), {"-t", table, "-A", chain, "-m", "owner", "--uid-owner", cfg.run_user,
                         "--gid-owner", cfg.run_group, "-j", "RETURN"});
  if (!runOk(adg)) return false;

  if (!addCoreBypass(cfg, command, table, chain, 1)) return false;
  addUidBypass(cfg, command, table, chain, 1, include_tether);

  for (const string& subnet : cfg.ignore_dest_list) {
    vector<string> rule = iptArgs(command);
    rule.insert(rule.end(), {"-t", table, "-A", chain, "-d", subnet, "-j", "RETURN"});
    if (!runOk(rule)) {
      logMsg(cfg, "Warning: Failed to add bypass for " + subnet + " (DNS resolution likely failed)",
             "警告：无法为 " + subnet + " 添加绕过规则（可能由于 DNS 解析失败）");
    }
  }

  for (const string& subnet : cfg.ignore_src_list) {
    vector<string> rule = iptArgs(command);
    rule.insert(rule.end(), {"-t", table, "-A", chain, "-s", subnet, "-j", "RETURN"});
    if (!runOk(rule)) {
      logMsg(cfg, "Warning: Failed to add bypass for source " + subnet,
             "警告：无法为源 " + subnet + " 添加绕过规则");
    }
  }

  const string port = to_string(cfg.redir_port);

  vector<string> udp = iptArgs(command);
  udp.insert(udp.end(), {"-t", table, "-A", chain, "-p", "udp", "--dport", "53", "-j", "REDIRECT",
                         "--to-ports", port});
  if (!runOk(udp)) return false;

  vector<string> tcp = iptArgs(command);
  tcp.insert(tcp.end(), {"-t", table, "-A", chain, "-p", "tcp", "--dport", "53", "-j", "REDIRECT",
                         "--to-ports", port});
  if (!runOk(tcp)) return false;

  if (!ensureOutputJump(command, table, chain)) return false;

  logMsg(cfg, "Applied iptables rules successfully", "成功应用 iptables 规则");
  return true;
}

void disableIptablesChain(const Config& cfg, const string& command, const string& chain) {
  logMsg(cfg, "Deleting " + chain + " chain and rules", "删除 " + chain + " 链及规则");

  vector<string> del = iptArgs(command);
  del.insert(del.end(), {"-t", "nat", "-D", "OUTPUT", "-j", chain});
  runOk(del);

  vector<string> flush = iptArgs(command);
  flush.insert(flush.end(), {"-t", "nat", "-F", chain});
  runOk(flush);

  vector<string> remove = iptArgs(command);
  remove.insert(remove.end(), {"-t", "nat", "-X", chain});
  runOk(remove);
}

bool enableIpv6Iptables(const Config& cfg) {
  if (!checkIpv6NatSupport()) {
    logMsg(cfg, "IPv6 NAT is not supported, skipping IPv6 DNS hijack",
           "IPv6 NAT 不支持，跳过 IPv6 DNS 劫持");
    return true;
  }

  return enableIptablesChain(cfg, "ip6tables", "ADGUARD_REDIRECT_DNS6", true);
}

void disableIpv6Iptables(const Config& cfg) {
  if (!checkIpv6NatSupport()) {
    logMsg(cfg, "IPv6 NAT is not supported, skipping IPv6 DNS hijack cleanup",
           "IPv6 NAT 不支持，跳过 IPv6 DNS 劫持清理");
    return;
  }

  disableIptablesChain(cfg, "ip6tables", "ADGUARD_REDIRECT_DNS6");
}

// ---------------------------------------------------------------- ipv6 block chain

bool addBlockIpv6Dns(const Config& cfg) {
  const string command = "ip6tables";
  const string table = "filter";
  const string chain = "ADGUARD_BLOCK_DNS";

  vector<string> list = iptArgs(command);
  list.insert(list.end(), {"-t", table, "-L", chain});
  if (runOk(list)) {
    logMsg(cfg, "ADGUARD_BLOCK_DNS chain already exists", "ADGUARD_BLOCK_DNS 链已经存在");

    if (!ensureOutputJump(command, table, chain)) return false;

    if (!addRunBypass(cfg, command, table, chain, 1)) return false;
    addUidBypass(cfg, command, table, chain, 1, true);
    return true;
  }

  logMsg(cfg, "Creating ADGUARD_BLOCK_DNS chain and adding rules",
         "创建 ADGUARD_BLOCK_DNS 链并添加规则");

  vector<string> create = iptArgs(command);
  create.insert(create.end(), {"-t", table, "-N", chain});
  if (!runOk(create)) return false;

  if (!addRunBypass(cfg, command, table, chain, 1)) return false;
  addUidBypass(cfg, command, table, chain, 1, true);

  vector<string> udp_reject = iptArgs(command);
  udp_reject.insert(udp_reject.end(), {"-t", table, "-A", chain, "-p", "udp", "--dport", "53", "-j",
                                       "REJECT", "--reject-with", "icmp6-port-unreachable"});
  if (!runOk(udp_reject)) {
    logMsg(cfg, "REJECT unavailable, falling back to DROP for udp",
           "REJECT 不可用，udp 回退到 DROP");

    vector<string> udp_drop = iptArgs(command);
    udp_drop.insert(udp_drop.end(),
                    {"-t", table, "-A", chain, "-p", "udp", "--dport", "53", "-j", "DROP"});
    if (!runOk(udp_drop)) return false;
  }

  vector<string> tcp_reject = iptArgs(command);
  tcp_reject.insert(tcp_reject.end(), {"-t", table, "-A", chain, "-p", "tcp", "--dport", "53", "-j",
                                       "REJECT", "--reject-with", "tcp-reset"});
  if (!runOk(tcp_reject)) {
    logMsg(cfg, "REJECT unavailable, falling back to DROP for tcp",
           "REJECT 不可用，tcp 回退到 DROP");

    vector<string> tcp_drop = iptArgs(command);
    tcp_drop.insert(tcp_drop.end(),
                    {"-t", table, "-A", chain, "-p", "tcp", "--dport", "53", "-j", "DROP"});
    if (!runOk(tcp_drop)) return false;
  }

  if (!ensureOutputJump(command, table, chain)) return false;

  logMsg(cfg, "Applied ipv6 iptables rules successfully", "成功应用 ipv6 iptables 规则");
  return true;
}

void delBlockIpv6Dns(const Config& cfg) {
  logMsg(cfg, "Deleting ADGUARD_BLOCK_DNS chain and rules", "删除 ADGUARD_BLOCK_DNS 链及规则");

  const string command = "ip6tables";
  const string table = "filter";
  const string chain = "ADGUARD_BLOCK_DNS";

  vector<string> del = iptArgs(command);
  del.insert(del.end(), {"-t", table, "-D", "OUTPUT", "-j", chain});
  runOk(del);

  vector<string> flush = iptArgs(command);
  flush.insert(flush.end(), {"-t", table, "-F", chain});
  runOk(flush);

  vector<string> remove = iptArgs(command);
  remove.insert(remove.end(), {"-t", table, "-X", chain});
  runOk(remove);
}

} // namespace

int cmdIptables(const Config& cfg, bool enable) {
  if (enable) {
    logMsg(cfg, "Enabling iptables and ipv6 DNS blocking if configured",
           "启用 iptables 和 ipv6 DNS 阻断（如果已配置）");

    if (!enableIptablesChain(cfg, "iptables", "ADGUARD_REDIRECT_DNS", false)) {
      return 1;
    }

    if (cfg.block_ipv6_dns) {
      logMsg(cfg, "IPv6 DNS mode: block (REJECT IPv6 DNS traffic)",
             "IPv6 DNS 模式: block (拒绝 IPv6 DNS 流量)");
      if (!addBlockIpv6Dns(cfg)) return 1;
    } else {
      logMsg(cfg, "IPv6 DNS mode: hijack (NAT REDIRECT to AdGuard Home)",
             "IPv6 DNS 模式: hijack (劫持 IPv6 到 AdGuard Home)");
      if (!enableIpv6Iptables(cfg)) return 1;
    }
    return 0;
  }

  logMsg(cfg, "Disabling iptables and ipv6 DNS blocking", "禁用 iptables 和 ipv6 DNS 阻断");

  disableIptablesChain(cfg, "iptables", "ADGUARD_REDIRECT_DNS");
  delBlockIpv6Dns(cfg);
  disableIpv6Iptables(cfg);
  return 0;
}

} // namespace agh
