#ifndef SWSS_EVPNMHORCH_H
#define SWSS_EVPNMHORCH_H

#include <memory>
#include <vector>

#include "orch.h"
#include "observer.h"
#include "ipaddress.h"
#include "macaddress.h"

/* APP_DB table fpmsyncd fills from FRR: the peers of each local Ethernet Segment, by its port */
#define APP_EVPN_ES_PEER_TABLE_NAME "EVPN_ES_PEER_TABLE"

/* A peer of a local Ethernet Segment in pure-L3 multihoming, with the router MAC it decapsulates
   the L3VNI with */
struct EvpnMhEsPeer
{
    swss::IpAddress vtep;
    swss::MacAddress router_mac;
};

struct EsCacheEntry
{
    /*
     * Lifecycle of the DF role, programmed as SAI_VLAN_MEMBER_ATTR_TUNNEL_TERM_BUM_TX_DROP
     * (true on the non-DF):
     * - VLAN member creation: Handled by portsorch querying evpnMhOrch
     * - EVPN_DF_TABLE and EVPN_ETHERNET_SEGMENT Updates: Handled by evpnMhOrch querying portsorch
     */
    bool is_df;

    EsCacheEntry()
    {
    }

    EsCacheEntry(bool is_df) : is_df(is_df)
    {
    }
};

class EvpnMhOrch : public Orch
{
public:
    EvpnMhOrch(vector<TableConnector> &connectors);
    ~EvpnMhOrch();

    bool isPortInterfaceAssociatedToEs(const std::string &port_name);
    bool isPortAndVlanAssociatedToEs(const std::string &port_name, sai_vlan_id_t vlan_id);
    bool isInterfaceDF(const std::string &port_name, sai_vlan_id_t vlan_id);
    /* Value for SAI_VLAN_MEMBER_ATTR_TUNNEL_TERM_BUM_TX_DROP (true = drop): true only on a
     * port configured in an ES whose EVPN_DF_TABLE entry for the VLAN says non-DF. Without
     * an entry the port does not drop: zebra sends no non-DF entry for an ES it considers
     * not ready, and no entry for a VLAN given its VNI after the port joined the ES. */
    bool isTunnelTermBumDropped(const std::string &port_name, sai_vlan_id_t vlan_id);
    /* The peers of the ES on the port, sorted by VTEP; empty when FRR names none */
    const std::vector<EvpnMhEsPeer> &getEsPeers(const std::string &port_name) const;

private:
    std::map<std::string, std::unique_ptr<EsCacheEntry>> m_esDataMap;
    std::map<std::string, bool> m_esIntfMap;
    std::map<std::string, std::vector<EvpnMhEsPeer>> m_esPeers;

    EsCacheEntry *getEsCache(const std::string &key);
    bool updateEsCache(string &key, KeyOpFieldsValuesTuple &t);
    bool deleteEsCache(string &key);
    void doEvpnEsDfTask(Consumer &consumer);
    void doEvpnEsIntfTask(Consumer &consumer);
    void doEvpnEsPeerTask(Consumer &consumer);
    bool vlanMembersApplyNonDF(string port_name);
    std::string stripVlanFromInterfaceName(const std::string interfaceName);

    void doTask(Consumer &consumer);
};

#endif /* SWSS_EVPNMHORCH_H */
