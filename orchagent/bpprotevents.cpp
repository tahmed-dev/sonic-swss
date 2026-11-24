#include "bpprotorch.h"
#include "portsorch.h"
#include "fdborch.h"
#include "notifier.h"
#include "notifications.h"
#include "sai_serialize.h"

#include <cinttypes>

extern sai_object_id_t gSwitchId;
extern sai_switch_api_t *sai_switch_api;

namespace
{
// A SAI read/callback may synchronously withdraw its group. Do not invalidate
// the in-flight attachment or its references; a failed commit retries later.
struct ReconcileGuard
{
    std::set<std::string> &running;
    std::string name;
    ~ReconcileGuard() { running.erase(name); }
};
bool samePort(const Port &left, const Port &right)
{
    return left.m_bridge_port_id == right.m_bridge_port_id &&
        left.m_bridge_port_generation == right.m_bridge_port_generation;
}
const char *pathName(sai_bridge_port_protection_state_t state)
{
    if (state == SAI_BRIDGE_PORT_PROTECTION_STATE_PRIMARY) return "PRIMARY";
    if (state == SAI_BRIDGE_PORT_PROTECTION_STATE_PROTECTION) return "PROTECTION";
    return "UNKNOWN";
}
const char *reasonName(sai_bridge_port_protection_event_t reason)
{
    if (reason == SAI_BRIDGE_PORT_PROTECTION_EVENT_PRIMARY_FAILURE) return "PRIMARY_FAILURE";
    if (reason == SAI_BRIDGE_PORT_PROTECTION_EVENT_PRIMARY_RECOVERY) return "PRIMARY_RECOVERY";
    if (reason == SAI_BRIDGE_PORT_PROTECTION_EVENT_SWITCHOVER_FAILED) return "SWITCHOVER_FAILED";
    return "UNKNOWN";
}
}

void BpProtOrch::registerSwitchover()
{
    sai_attr_capability_t capability{};
    if (sai_query_attribute_capability(gSwitchId, SAI_OBJECT_TYPE_SWITCH,
            SAI_SWITCH_ATTR_BRIDGE_PORT_HW_PROTECTION_SWITCHOVER_NOTIFY, &capability) != SAI_STATUS_SUCCESS ||
        !capability.set_implemented)
    {
        BP_PROT_LOG(SWSS_NOTICE, "event=hw_switchover_notification_unsupported");
        return;
    }
    sai_attribute_t attr;
    attr.id = SAI_SWITCH_ATTR_BRIDGE_PORT_HW_PROTECTION_SWITCHOVER_NOTIFY;
    attr.value.ptr = (void *)on_bridge_port_hw_protection_switchover;
    const auto status = sai_switch_api->set_switch_attribute(gSwitchId, &attr);
    if (status != SAI_STATUS_SUCCESS)
    {
        BP_PROT_LOG(SWSS_ERROR, "event=hw_switchover_notification_register_failed status=%d", status);
        return;
    }
    m_asicDb = std::make_unique<DBConnector>("ASIC_DB", 0);
    m_switchoverConsumer = new NotificationConsumer(m_asicDb.get(), "NOTIFICATIONS");
    m_switchoverConsumer->setOpAllowList({SAI_SWITCH_NOTIFICATION_NAME_BRIDGE_PORT_HW_PROTECTION_SWITCHOVER});
    Orch::addExecutor(new Notifier(m_switchoverConsumer, this, "BRIDGE_PORT_PROTECTION_SWITCHOVER"));
}

void BpProtOrch::doTask(NotificationConsumer &consumer)
{
    std::string op, data;
    std::vector<FieldValueTuple> values;
    consumer.pop(op, data, values);
    if (&consumer != m_switchoverConsumer || op != SAI_SWITCH_NOTIFICATION_NAME_BRIDGE_PORT_HW_PROTECTION_SWITCHOVER)
        return;
    uint32_t count = 0;
    sai_bridge_port_hw_protection_switchover_notification_data_t *events = nullptr;
    sai_deserialize_bridge_port_hw_protection_switchover_ntf(data, count, &events);
    for (uint32_t i = 0; i < count; ++i)
        switchover(events[i]);
    sai_deserialize_free_bridge_port_hw_protection_switchover_ntf(count, events);
}

/*
 * The SAI committed a bridge port to a path. In software mode bpProtOrch selects
 * the path itself; it records what the SAI reports, as it does a readback.
 */
void BpProtOrch::switchover(const sai_bridge_port_hw_protection_switchover_notification_data_t &event)
{
    Port port;
    if (!m_ports || !m_ports->getPortByBridgePortId(event.bridge_port_id, port))
    {
        BP_PROT_LOG(SWSS_INFO, "event=hw_switchover_ignored bridge_port=0x%" PRIx64 " reason=unknown_bridge_port",
            event.bridge_port_id);
        return;
    }
    auto found = m_attachments.find(port.m_alias);
    if (found == m_attachments.end() || !found->second.active || found->second.port != event.bridge_port_id)
    {
        BP_PROT_LOG(SWSS_INFO, "event=hw_switchover_ignored ifname=%s reason=not_attached", port.m_alias.c_str());
        return;
    }
    auto &attachment = found->second;
    const char *current = pathName(event.current_state);
    BP_PROT_LOG(SWSS_NOTICE, "event=hw_switchover ifname=%s previous=%s current=%s reason=%s programmed=%s",
        port.m_alias.c_str(), pathName(event.previous_state), current, reasonName(event.reason),
        attachment.programmed.c_str());
    recordObservation(port.m_alias, attachment, current);
    const bool steady = !attachment.pathPending && !attachment.verificationPending &&
        attachment.observed == attachment.programmed;
    publishRuntime(port.m_alias, steady ? "STEADY" : "INCONSISTENT", "hw_switchover",
        attachment.observed, attachment.programmed);
}

BpProtOrch::~BpProtOrch()
{
    detachObservers();
}

void BpProtOrch::detachObservers()
{
    // OrchDaemon calls this before destroying any subject; standalone fixtures
    // may call it explicitly. Do not deprogram hardware during process exit.
    if (!m_observersAttached) return;
    m_fsmTimer->stop();
    m_ports->detach(this);
    m_groups->detach(this);
    if (m_fdbs) m_fdbs->detach(this);
    m_fdbs = nullptr;
    m_observersAttached = false;
}

void BpProtOrch::reconcile(const std::string &ifname)
{
    if (!m_reconciling.insert(ifname).second) return;
    ReconcileGuard guard{m_reconciling, ifname};
    reconcileAttachment(ifname);
}

void BpProtOrch::groupEvent(const L2NhgUpdate &event)
{
    sai_object_id_t current = SAI_NULL_OBJECT_ID;
    const bool ready = m_groups->getNhgOid(event.nhg_id, current);
    if (event.change == L2NhgChange::READY && (!ready || current != event.oid)) return;
    std::vector<std::string> affected;
    for (const auto &entry : m_attachments)
    {
        auto binding = m_bindings.find(entry.first);
        bool desired = binding != m_bindings.end() && binding->second == event.nhg_id;
        bool held = false;
        for (const auto &reference : {entry.second.reference, entry.second.replacement, entry.second.next})
            if (reference.token && reference.nhg_id == event.nhg_id && reference.oid == event.oid) held = true;
        // An old physical-removal event cannot disturb a recreated ID/OID.
        if (ready && current != event.oid) desired = false;
        if (desired || held) affected.push_back(entry.first);
    }
    for (const auto &name : affected) reconcile(name);
}

void BpProtOrch::update(SubjectType type, void *context)
{
    if (!m_observersAttached || !context) return;
    if (type == SUBJECT_TYPE_FDB_CHANGE)
    {
        macMoveFdbUpdate(*static_cast<FdbUpdate *>(context));
        return;
    }
    if (type == SUBJECT_TYPE_L2_NHG_CHANGE)
    {
        groupEvent(*static_cast<L2NhgUpdate *>(context));
        return;
    }
    if (type == SUBJECT_TYPE_BRIDGE_PORT_PRE_REMOVE)
    {
        auto &event = *static_cast<BridgePortRemovalUpdate *>(context);
        auto found = m_attachments.find(event.port.m_alias);
        Port current;
        if (found == m_attachments.end() || event.port.m_type != Port::LAG ||
            !m_ports->getPort(event.port.m_alias, current) || !samePort(current, event.port)) return;
        if (found->second.port && (found->second.port != event.port.m_bridge_port_id ||
            found->second.generation != event.port.m_bridge_port_generation))
        {
            // Drain an older attachment before recording this removal identity.
            reconcile(event.port.m_alias);
            found = m_attachments.find(event.port.m_alias);
            if (found == m_attachments.end()) return;
            if (found->second.port)
            {
                event.ready = false;
                return;
            }
        }
        auto &attachment = found->second;
        attachment.removing = true;
        // Remember the removal identity even if the binding has not attached.
        if (!attachment.port)
        {
            attachment.port = event.port.m_bridge_port_id;
            attachment.generation = event.port.m_bridge_port_generation;
        }
        reconcile(event.port.m_alias);
        found = m_attachments.find(event.port.m_alias);
        if (m_reconciling.count(event.port.m_alias) || (found != m_attachments.end() &&
            (found->second.reference.token || found->second.replacement.token || found->second.next.token)))
            event.ready = false;
        return;
    }
    if (type == SUBJECT_TYPE_BRIDGE_PORT_CHANGE || type == SUBJECT_TYPE_PORT_CHANGE)
    {
        const auto &event = *static_cast<PortUpdate *>(context);
        if (event.port.m_type != Port::LAG) return;
        auto found = m_attachments.find(event.port.m_alias);
        if (found == m_attachments.end()) return;
        auto &attachment = found->second;
        if (type == SUBJECT_TYPE_BRIDGE_PORT_CHANGE && !event.add)
        {
            if (attachment.port != event.removedBridgePortId ||
                attachment.generation != event.removedBridgePortGeneration) return;
            // PortsOrch has confirmed physical removal. No SAI write may now
            // target this OID, since an allocator can immediately reuse it.
            m_groups->unrefNhg(attachment.reference);
            m_groups->unrefNhg(attachment.replacement);
            m_groups->unrefNhg(attachment.next);
            // Physical-removal proof releases old pins, not a platform capability failure.
            const bool blocked = attachment.blocked;
            const auto operation = attachment.terminalOperation;
            const auto attributes = attachment.terminalAttributes;
            const auto status = attachment.terminalStatus;
            attachment = {};
            attachment.blocked = blocked; attachment.terminalOperation = operation;
            attachment.terminalAttributes = attributes; attachment.terminalStatus = status;
        }
        else if (event.add)
        {
            Port current;
            if (!m_ports->getPort(event.port.m_alias, current) || !samePort(current, event.port)) return;
            attachment.removing = false; // Includes an explicit removal cancellation.
        }
        reconcile(event.port.m_alias);
        return;
    }
    if (type == SUBJECT_TYPE_PORT_OPER_STATE_CHANGE)
    {
        const auto &event = *static_cast<PortOperStateUpdate *>(context);
        Port current;
        if (event.port.m_type != Port::LAG || !m_ports->getPort(event.port.m_alias, current) ||
            !samePort(current, event.port) || current.m_oper_status != event.operStatus) return;
        // Aggregate state is authoritative; duplicate events cannot restart WTR.
        auto found = m_attachments.find(event.port.m_alias);
        if (found != m_attachments.end() &&
            found->second.linkUp != (event.operStatus == SAI_PORT_OPER_STATUS_UP))
        {
            found->second.retryEvent = true;
            found->second.cleanupRetryAt = 0; found->second.cleanupRetryAttempts = 0;
        }
        reconcile(event.port.m_alias);
    }
}

std::string BpProtOrch::pendingDependencies(const std::string &ifname) const
{
    std::vector<std::string> pending;
    auto binding = m_bindings.find(ifname);
    sai_object_id_t group;
    if (binding == m_bindings.end()) pending.push_back("BINDING");
    else if (!m_groups->getNhgOid(binding->second, group)) pending.push_back("NHG");
    auto attachment = m_attachments.find(ifname);
    Port port;
    if (attachment != m_attachments.end() && attachment->second.removing)
        pending.push_back("BRIDGE_PORT_REMOVAL");
    else if (!m_ports->getPort(ifname, port) || port.m_type != Port::LAG || !port.m_bridge_port_id)
        pending.push_back("BRIDGE_PORT");
    std::string result;
    for (const auto &dependency : pending)
    {
        if (!result.empty()) result += ',';
        result += dependency;
    }
    return result;
}
