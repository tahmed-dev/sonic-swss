/*
 * [lab] Bridge-port protection switchover by MAC move.
 *
 * A stopgap until the switch SAI implements the bridge-port protection
 * attributes of opencomputeproject/SAI#2332; the 8122X's Cisco SAI 1.18.1
 * implements only SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_NEXT_HOP_GROUP_ID.
 * When the SAI cannot set SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_ADMIN_MODE,
 * the protection group is still bound to the protected PortChannel's bridge
 * port, and the path is selected by moving the FDB entries of that bridge port:
 * PROTECTION moves them, as static entries, to the bridge port of the VXLAN
 * tunnel to the ES peer (the protection group's ready member with the lowest
 * ID), and PRIMARY moves them back with their own type. The entries are moved
 * through the SAI directly; FdbOrch keeps them on the PortChannel. The moved
 * entries are tracked, so one FdbOrch flushes while they are moved is removed
 * from the tunnel, and one it reprograms elsewhere is left to it.
 *
 * An entry the SAI cannot take to the tunnel is put back on the PortChannel
 * and kept there: Cisco's SDK cannot move a MAC that routed neighbors use onto
 * a VXLAN port. While the port is down, its hosts are left to the EVPN-MH
 * detour, which starts from FdbOrch's flush notification for the MAC.
 *
 * The tunnel port is named as EVPN names a remote VTEP's (Port_EVPN_<ip>):
 * do not map an L2VNI towards the peer while the MACs are moved.
 *
 * On cisco-8000 the switchover is taken without a query: its syncd keeps the
 * SAI 1.18 headers its libsai was built with (SAI 1.19 grew sai_attribute_t),
 * and an attribute it does not know makes it throw.
 */
#include <algorithm>
#include <cinttypes>
#include <cstdlib>
#include <cstring>
#include <limits>

#include "bpprotorch.h"
#include "directory.h"
#include "fdborch.h"
#include "portsorch.h"
#include "swssnet.h"
#include "vxlanorch.h"

extern sai_object_id_t gSwitchId;
extern sai_bridge_api_t *sai_bridge_api;
extern sai_fdb_api_t *sai_fdb_api;
extern FdbOrch *gFdbOrch;
extern Directory<Orch*> gDirectory;

namespace
{
constexpr auto protectionPath = SAI_BRIDGE_PORT_PROTECTION_ADMIN_MODE_PROTECTION;

const char *macMovePathName(int32_t mode)
{
    if (mode == SAI_BRIDGE_PORT_PROTECTION_ADMIN_MODE_PRIMARY) return "PRIMARY";
    if (mode == protectionPath) return "PROTECTION";
    return "UNKNOWN";
}

uint64_t macMoveDeadline(uint64_t now, uint64_t delay)
{
    return delay > std::numeric_limits<uint64_t>::max() - now ?
        std::numeric_limits<uint64_t>::max() : now + delay;
}

sai_fdb_entry_t macMoveKey(const FdbEntry &entry)
{
    sai_fdb_entry_t fdb{};
    fdb.switch_id = gSwitchId;
    memcpy(fdb.mac_address, entry.mac.getMac(), sizeof(sai_mac_t));
    fdb.bv_id = entry.bv_id;
    return fdb;
}

bool macMoveUnsupported(sai_status_t status)
{
    return status == SAI_STATUS_NOT_SUPPORTED || status == SAI_STATUS_NOT_IMPLEMENTED ||
        (status <= SAI_STATUS_ATTR_NOT_SUPPORTED_0 && status >= SAI_STATUS_ATTR_NOT_SUPPORTED_MAX) ||
        (status <= SAI_STATUS_ATTR_NOT_IMPLEMENTED_0 && status >= SAI_STATUS_ATTR_NOT_IMPLEMENTED_MAX);
}
}

// The protection group is bound only where the SAI implements the binding; the
// MAC move needs only the group's peer (Cisco SAI 1.18.1 rejects the binding).
bool BpProtOrch::macMoveSetGroup(sai_object_id_t port, sai_object_id_t group, sai_status_t &status)
{
    if (m_macMoveGroup == 0)
    {
        status = SAI_STATUS_SUCCESS;
        return true;
    }
    sai_attribute_t attr{};
    attr.id = SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_NEXT_HOP_GROUP_ID;
    attr.value.oid = group;
    status = sai_bridge_api->set_bridge_port_attribute(port, &attr);
    if (macMoveUnsupported(status))
    {
        BP_PROT_LOG(SWSS_NOTICE, "event=mac_move_group_unsupported status=%d: the SAI cannot bind a protection "
            "group to a bridge port, so the MACs are moved without it (lab)", status);
        m_macMoveGroup = 0;
        status = SAI_STATUS_SUCCESS;
        return true;
    }
    if (status == SAI_STATUS_SUCCESS) m_macMoveGroup = 1;
    return status == SAI_STATUS_SUCCESS;
}

bool BpProtOrch::macMoveSwitchover()
{
    if (m_macMove < 0)
    {
        // The Cisco syncd is built with SAI 1.18 headers, the ABI of its libsai, so it
        // cannot parse a query for this SAI 1.19 attribute: that SAI lacks it anyway.
        const std::string platform = getenv("platform") ? getenv("platform") : "";
        sai_attr_capability_t capability{};
        sai_status_t status = SAI_STATUS_NOT_SUPPORTED;
        if (platform != CISCO_8000_PLATFORM_SUBSTRING)
            status = sai_query_attribute_capability(gSwitchId, SAI_OBJECT_TYPE_BRIDGE_PORT,
                SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_ADMIN_MODE, &capability);
        m_macMove = (status != SAI_STATUS_SUCCESS || !capability.set_implemented) ? 1 : 0;
        if (m_macMove)
        {
            BP_PROT_LOG(SWSS_NOTICE, "event=mac_move_switchover platform=%s status=%d: the SAI cannot set the "
                "protection admin mode, so the protection path is selected by moving the protected port's MACs (lab)",
                platform.c_str(), status);
            if (m_observersAttached && gFdbOrch)
            {
                m_fdbs = gFdbOrch;
                m_fdbs->attach(this);
            }
        }
    }
    return m_macMove == 1;
}

bool BpProtOrch::macMovePeerPort(uint32_t nhgId, std::string &peer, sai_object_id_t &bridgePort)
{
    std::string tunnelName;
    auto tunnels = gDirectory.get<VxlanTunnelOrch*>();
    if (!tunnels || !m_groups->getProtectionPeer(nhgId, peer, tunnelName) || !tunnels->isTunnelExists(tunnelName))
        return false;
    const auto name = tunnels->getTunnelPortName(peer);
    Port port;
    if (!m_ports->getPort(name, port))
    {
        // Learning stays off: only the moved entries forward to the peer.
        if (!m_ports->addTunnel(name, tunnels->getVxlanTunnel(tunnelName)->getTunnelId(), false) ||
            !m_ports->getPort(name, port))
            return false;
        m_macMovePorts[name].createdPort = true;
    }
    if (!port.m_bridge_port_id)
    {
        if (!m_ports->addBridgePort(port) || !m_ports->getPort(name, port) || !port.m_bridge_port_id)
            return false;
        m_macMovePorts[name].createdBridgePort = true;
    }
    bridgePort = port.m_bridge_port_id;
    return true;
}

bool BpProtOrch::macMovePeerCurrent(const std::string &ifname, const Attachment &attachment)
{
    std::string peer, tunnelName;
    const auto binding = m_bindings.find(ifname);
    return attachment.movedPort && binding != m_bindings.end() &&
        m_groups->getProtectionPeer(binding->second, peer, tunnelName) && peer == attachment.movedPeer;
}

sai_status_t BpProtOrch::macMoveEntry(const FdbEntry &entry, const FdbData &data, sai_object_id_t bridgePort,
    const std::string &peer)
{
    const auto fdb = macMoveKey(entry);
    std::vector<sai_attribute_t> attrs;
    sai_attribute_t attr{};
    attr.id = SAI_FDB_ENTRY_ATTR_TYPE;
    // A moved entry learns nothing on the tunnel, so it must not age out there.
    attr.value.s32 = peer.empty() ? data.sai_fdb_type : SAI_FDB_ENTRY_TYPE_STATIC;
    attrs.push_back(attr);
    attr = {};
    attr.id = SAI_FDB_ENTRY_ATTR_BRIDGE_PORT_ID;
    attr.value.oid = bridgePort;
    attrs.push_back(attr);
    if (!peer.empty())
    {
        attr = {};
        attr.id = SAI_FDB_ENTRY_ATTR_ENDPOINT_IP;
        swss::copy(attr.value.ipaddr, swss::IpAddress(peer));
        attrs.push_back(attr);
    }
    else if (data.allow_mac_move)
    {
        attr = {};
        attr.id = SAI_FDB_ENTRY_ATTR_ALLOW_MAC_MOVE;
        attr.value.booldata = true;
        attrs.push_back(attr);
    }
    attr = {};
    attr.id = SAI_FDB_ENTRY_ATTR_PACKET_ACTION;
    attr.value.s32 = data.discard == "true" ? SAI_PACKET_ACTION_DROP : SAI_PACKET_ACTION_FORWARD;
    attrs.push_back(attr);

    // As FdbOrch moves a local entry to a VTEP: remove it and create it again.
    // The create decides: after an earlier failed create there is nothing to remove.
    auto status = sai_fdb_api->remove_fdb_entry(&fdb);
    if (status != SAI_STATUS_SUCCESS)
        BP_PROT_LOG(SWSS_INFO, "event=mac_move_remove mac=%s bv_id=0x%" PRIx64 " status=%d",
            entry.mac.to_string().c_str(), entry.bv_id, status);
    status = sai_fdb_api->create_fdb_entry(&fdb, static_cast<uint32_t>(attrs.size()), attrs.data());
    if (status != SAI_STATUS_SUCCESS)
    {
        // A refusal to take the MAC to the tunnel is expected; macMoveKeep() reports it.
        if (!peer.empty() && macMoveUnsupported(status))
            BP_PROT_LOG(SWSS_INFO, "event=mac_move_create_failed mac=%s bv_id=0x%" PRIx64 " to=0x%" PRIx64
                " peer=%s status=%d", entry.mac.to_string().c_str(), entry.bv_id, bridgePort, peer.c_str(), status);
        else
            BP_PROT_LOG(SWSS_ERROR, "event=mac_move_create_failed mac=%s bv_id=0x%" PRIx64 " to=0x%" PRIx64
                " peer=%s status=%d", entry.mac.to_string().c_str(), entry.bv_id, bridgePort,
                peer.empty() ? "-" : peer.c_str(), status);
    }
    return status;
}

bool BpProtOrch::macMoveRemove(const FdbEntry &entry)
{
    const auto fdb = macMoveKey(entry);
    const auto status = sai_fdb_api->remove_fdb_entry(&fdb);
    if (status == SAI_STATUS_SUCCESS || status == SAI_STATUS_ITEM_NOT_FOUND) return true;
    BP_PROT_LOG(SWSS_ERROR, "event=mac_move_remove_failed mac=%s bv_id=0x%" PRIx64 " status=%d",
        entry.mac.to_string().c_str(), entry.bv_id, status);
    return false;
}

// The SAI cannot take the MAC to the tunnel: Cisco's SDK cannot move a MAC that
// routed neighbors use onto a VXLAN port. Put it back on the PortChannel as it
// was; while the port is down, the EVPN-MH detour carries its hosts.
bool BpProtOrch::macMoveKeep(const std::string &ifname, Attachment &attachment, const FdbEntry &entry,
    const FdbData &data, sai_status_t status)
{
    if (!macMoveUnsupported(status) || macMoveEntry(entry, data, attachment.port, "") != SAI_STATUS_SUCCESS)
        return false;
    const auto key = std::make_pair(entry.mac, entry.bv_id);
    attachment.movedEntries.erase(key);
    if (attachment.keptEntries.insert(key).second)
        BP_PROT_LOG(SWSS_NOTICE, "event=mac_move_unsupported ifname=%s mac=%s bv_id=0x%" PRIx64 " status=%d: "
            "kept on the port for the EVPN-MH detour (lab)", ifname.c_str(), entry.mac.to_string().c_str(),
            entry.bv_id, status);
    return true;
}

// Hand the kept entries to FdbOrch's flush observers while the port is down,
// once per down period: the EVPN-MH detour of their hosts starts from that, as
// it would from the port's flush, which bridge-port protection suppresses.
void BpProtOrch::macMoveDetour(const std::string &ifname, Attachment &attachment)
{
    Port port;
    if (!gFdbOrch || !m_ports->getPort(ifname, port)) return;
    if (port.m_oper_status == SAI_PORT_OPER_STATUS_UP)
    {
        attachment.detouredEntries.clear();
        return;
    }
    std::vector<FdbEntry> entries;
    for (const auto &key : attachment.keptEntries)
    {
        if (!attachment.detouredEntries.insert(key).second) continue;
        FdbEntry entry;
        entry.mac = key.first;
        entry.bv_id = key.second;
        entries.push_back(entry);
    }
    if (entries.empty()) return;
    BP_PROT_LOG(SWSS_NOTICE, "event=mac_move_detour ifname=%s macs=%zu", ifname.c_str(), entries.size());
    gFdbOrch->notifyFlushEntries(port, entries);
}

bool BpProtOrch::macMoveTo(const std::string &ifname, Attachment &attachment, int32_t selected)
{
    if (!gFdbOrch || !attachment.port) return false;
    std::string peer;
    sai_object_id_t target = attachment.port;
    bool sameTarget = false;
    if (selected == protectionPath)
    {
        const auto binding = m_bindings.find(ifname);
        if (binding == m_bindings.end() || !macMovePeerPort(binding->second, peer, target))
        {
            BP_PROT_LOG(SWSS_WARN, "event=mac_move_no_peer ifname=%s", ifname.c_str());
            return false;
        }
        sameTarget = attachment.movedPort == target;
        // Recorded before the entries move, so a partial move is still restored.
        attachment.movedPort = target;
        attachment.movedPeer = peer;
    }
    else if (!attachment.movedPort && attachment.movedEntries.empty())
    {
        attachment.keptEntries.clear();
        attachment.detouredEntries.clear();
        return true;
    }

    // FdbOrch keeps every entry on the PortChannel's bridge port, wherever it was moved.
    unsigned moved = 0, kept = 0, failed = 0;
    auto unseen = attachment.movedEntries;
    auto unseenKept = attachment.keptEntries;
    for (const auto &entry : gFdbOrch->getBridgePortEntries(attachment.port))
    {
        const auto key = std::make_pair(entry.first.mac, entry.first.bv_id);
        unseen.erase(key);
        unseenKept.erase(key);
        // Kept on the port: the SAI cannot take it to the tunnel.
        if (attachment.keptEntries.count(key)) continue;
        // A retried pass to the same peer leaves the entries already there alone.
        if (sameTarget && attachment.movedEntries.count(key)) continue;
        const auto status = macMoveEntry(entry.first, entry.second, target, peer);
        if (status == SAI_STATUS_SUCCESS)
        {
            ++moved;
            if (peer.empty()) attachment.movedEntries.erase(key);
            else attachment.movedEntries.insert(key);
            continue;
        }
        if (!peer.empty() && macMoveKeep(ifname, attachment, entry.first, entry.second, status))
        {
            ++kept;
            continue;
        }
        ++failed;
        attachment.movedEntries.erase(key);
    }
    // A kept entry FdbOrch no longer holds here is FdbOrch's alone.
    for (const auto &key : unseenKept)
    {
        attachment.keptEntries.erase(key);
        attachment.detouredEntries.erase(key);
    }
    // A moved entry FdbOrch no longer holds here: it owns one it reprogrammed
    // elsewhere, and one it forgot without telling us is removed.
    for (const auto &key : unseen)
    {
        FdbEntry entry;
        entry.mac = key.first;
        entry.bv_id = key.second;
        FdbData data;
        if (!gFdbOrch->getFdbData(entry, data) && !macMoveRemove(entry))
        {
            ++failed;
            continue;
        }
        attachment.movedEntries.erase(key);
    }
    BP_PROT_LOG(SWSS_NOTICE, "event=mac_move ifname=%s path=%s peer=%s moved=%u kept=%u failed=%u",
        ifname.c_str(), macMovePathName(selected), peer.empty() ? "-" : peer.c_str(), moved, kept, failed);
    if (!peer.empty()) macMoveDetour(ifname, attachment);
    if (failed) return false;
    if (peer.empty())
    {
        attachment.movedPort = SAI_NULL_OBJECT_ID;
        attachment.movedPeer.clear();
        attachment.keptEntries.clear();
        attachment.detouredEntries.clear();
    }
    macMoveReleasePorts();
    return true;
}

void BpProtOrch::macMoveReleasePorts()
{
    auto tunnels = gDirectory.get<VxlanTunnelOrch*>();
    for (auto it = m_macMovePorts.begin(); it != m_macMovePorts.end();)
    {
        bool used = false;
        for (const auto &attachment : m_attachments)
            if (attachment.second.movedPort && tunnels &&
                tunnels->getTunnelPortName(attachment.second.movedPeer) == it->first) used = true;
        Port port;
        if (used || !m_ports->getPort(it->first, port)) { ++it; continue; }
        if (it->second.createdBridgePort && port.m_bridge_port_id)
        {
            if (!m_ports->removeBridgePort(port)) { ++it; continue; }
            it->second.createdBridgePort = false;
            m_ports->getPort(it->first, port);
        }
        if (it->second.createdPort && !m_ports->removeTunnel(port)) { ++it; continue; }
        it = m_macMovePorts.erase(it);
    }
}

bool BpProtOrch::reconcileMacMove(const std::string &ifname, Attachment &attachment, sai_object_id_t group,
    bool attaching)
{
    if (attachment.verificationGroup != group)
    {
        attachment.verificationGroup = group; attachment.verificationPending = false;
        attachment.repairAttributes = false; attachment.retryAttempts = 0; attachment.retryAt = 0;
    }
    attachment.pathPending = true;
    if (attachment.blocked || m_now() < attachment.retryAt) return false;

    Port current;
    if (!m_ports->getPort(ifname, current) || current.m_bridge_port_id != attachment.port ||
        current.m_bridge_port_generation != attachment.generation)
    {
        publishRuntime(ifname, "INCONSISTENT", attaching ? "bridge_port_dependency_changed" : "path_dependency_changed");
        return false;
    }

    // Bind the protection group: the one protection attribute the SAI may implement.
    sai_status_t written = SAI_STATUS_SUCCESS;
    if (attaching || attachment.repairAttributes)
    {
        macMoveSetGroup(attachment.port, group, written);
        attachment.repairAttributes = written != SAI_STATUS_SUCCESS;
    }

    if (written == SAI_STATUS_SUCCESS && macMoveTo(ifname, attachment, attachment.selected))
    {
        attachment.programmed = macMovePathName(attachment.selected);
        recordObservation(ifname, attachment, attachment.programmed);
        attachment.retryAttempts = 0; attachment.retryAt = 0;
        attachment.verificationPending = true; // As reconcileProgramming(): the caller commits.
        return true;
    }

    if (attachment.retryAttempts < std::numeric_limits<unsigned>::max()) ++attachment.retryAttempts;
    attachment.retryAt = macMoveDeadline(m_now(),
        std::min<uint64_t>(100ULL << std::min(attachment.retryAttempts - 1, 6u), 5000));
    publishRuntime(ifname, "INCONSISTENT", written != SAI_STATUS_SUCCESS ? "path_write_failed" : "mac_move_failed",
        attachment.observed, attachment.programmed);
    BP_PROT_LOG(SWSS_ERROR, "event=mac_move_retry ifname=%s write=%d attempt=%u", ifname.c_str(), written,
        attachment.retryAttempts);
    return false;
}

bool BpProtOrch::clearMacMove(const std::string &ifname, Attachment &attachment)
{
    // Put the MACs back on the PortChannel before the group goes.
    if ((attachment.movedPort || !attachment.movedEntries.empty()) &&
        !macMoveTo(ifname, attachment, SAI_BRIDGE_PORT_PROTECTION_ADMIN_MODE_PRIMARY))
    {
        scheduleCleanupRetry(attachment);
        publishRuntime(ifname, "INCONSISTENT", "mac_move_restore_failed");
        return false;
    }
    sai_status_t status = SAI_STATUS_SUCCESS;
    if (!macMoveSetGroup(attachment.port, SAI_NULL_OBJECT_ID, status) && status != SAI_STATUS_ITEM_NOT_FOUND)
    {
        sai_attribute_t clear{};
        clear.id = SAI_BRIDGE_PORT_ATTR_BRIDGE_PORT_PROTECTION_NEXT_HOP_GROUP_ID;
        clear.value.oid = SAI_NULL_OBJECT_ID;
        if (!result(ifname, attachment, status, "set", &clear, 1)) return false;
    }
    macMoveReleasePorts();
    return true;
}

void BpProtOrch::macMoveFdbUpdate(const FdbUpdate &update)
{
    if (m_macMove != 1 || !gFdbOrch) return;
    const auto key = std::make_pair(update.entry.mac, update.entry.bv_id);
    FdbData data;
    const bool held = update.add && gFdbOrch->getFdbData(update.entry, data);
    for (auto &entry : m_attachments)
    {
        auto &attachment = entry.second;
        // A kept entry is FdbOrch's as it was; it is forgotten here once FdbOrch
        // removes it or writes it elsewhere.
        if (attachment.keptEntries.count(key))
        {
            if (held && data.bridge_port_id == attachment.port) return;
            attachment.keptEntries.erase(key);
            attachment.detouredEntries.erase(key);
            continue;
        }
        if (!attachment.movedEntries.count(key)) continue;
        if (!update.add)
        {
            // A flush notification (no port) only clears FdbOrch's cache, so the
            // moved entry is still on the tunnel; FdbOrch removed any other itself.
            if (update.port.m_alias.empty() && !macMoveRemove(update.entry))
            {
                // The next move pass finds it unseen and removes it again.
                attachment.pathPending = true;
                attachment.retryAt = 0;
                return;
            }
            attachment.movedEntries.erase(key);
            return;
        }
        if (held && data.bridge_port_id != attachment.port)
            attachment.movedEntries.erase(key); // FdbOrch has reprogrammed it elsewhere.
        break;
    }
    if (!update.add) return;

    // An entry FdbOrch writes on a PortChannel whose MACs are moved goes the same way.
    auto found = m_attachments.find(update.port.m_alias);
    if (found == m_attachments.end() || !found->second.movedPort) return;
    auto &attachment = found->second;
    if (!held || data.bridge_port_id != attachment.port) return;
    const auto status = macMoveEntry(update.entry, data, attachment.movedPort, attachment.movedPeer);
    if (status == SAI_STATUS_SUCCESS)
    {
        attachment.movedEntries.insert(key);
        return;
    }
    if (macMoveKeep(update.port.m_alias, attachment, update.entry, data, status))
    {
        macMoveDetour(update.port.m_alias, attachment);
        return;
    }
    // Moving the whole port again on the next pass retries it.
    attachment.pathPending = true;
    attachment.retryAt = 0;
}
