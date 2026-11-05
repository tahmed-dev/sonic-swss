#define private public
#include "directory.h"
#undef private
#define protected public
#include "orch.h"
#undef protected
#define private public
#include "routeorch.h"
#undef private
#include "ut_helper.h"
#include "mock_orchagent_main.h"
#include "mock_sai_api.h"
#include "mock_orch_test.h"
#include "mock_table.h"
#include "subscriberstatetable.h"
#include "swssnet.h"

EXTERN_MOCK_FNS

extern std::string gMySwitchType;
extern std::string gMyHostName;
extern std::string gMyAsicName;
extern bool gMultiAsicVoq;

namespace neighorch_test
{
    DEFINE_SAI_API_MOCK(neighbor);
    DEFINE_SAI_GENERIC_API_OBJECT_BULK_MOCK(next_hop, next_hop);
    DEFINE_SAI_API_MOCK_SPECIFY_ENTRY_WITH_SET(route, route);
    using namespace std;
    using namespace mock_orch_test;
    using ::testing::_;
    using ::testing::DoAll;
    using ::testing::Invoke;
    using ::testing::Return;
    using ::testing::SetArgPointee;
    using ::testing::Throw;

    static const string TEST_IP = "10.10.10.10";
    static const string VRF_3000 = "Vrf3000";
    static const NeighborEntry VLAN1000_NEIGH = NeighborEntry(TEST_IP, VLAN_1000);
    static const NeighborEntry VLAN2000_NEIGH = NeighborEntry(TEST_IP, VLAN_2000);
    static const NeighborEntry VLAN3000_NEIGH = NeighborEntry(TEST_IP, VLAN_3000);
    static const NeighborEntry VLAN4000_NEIGH = NeighborEntry(TEST_IP, VLAN_4000);
    static const string PEER_VTEP = "10.1.0.33";
    static const string PEER_RMAC = "84:7c:ee:60:cf:f0";
    static const string PEER2_VTEP = "10.1.0.34";
    static const string PEER2_RMAC = "84:7c:ee:60:cf:f1";
    static const uint32_t L3VNI = 10200;
    static const sai_object_id_t DETOUR_NH_ID = 0x4000000000abc;
    static const sai_object_id_t DETOUR_NH2_ID = 0x4000000000abd;
    static const string PORTCHANNEL1 = "PortChannel1";

    struct VoqGlobalsGuard
    {
        string switch_type = gMySwitchType;
        string host_name = gMyHostName;
        string asic_name = gMyAsicName;
        bool multi_asic_voq = gMultiAsicVoq;

        ~VoqGlobalsGuard()
        {
            gMySwitchType = switch_type;
            gMyHostName = host_name;
            gMyAsicName = asic_name;
            gMultiAsicVoq = multi_asic_voq;
        }
    };

    struct PortListGuard
    {
        string alias;
        bool port_exists;
        Port port;

        explicit PortListGuard(const string &alias) : alias(alias)
        {
            auto port_it = gPortsOrch->m_portList.find(alias);
            port_exists = (port_it != gPortsOrch->m_portList.end());
            if (port_exists)
            {
                port = port_it->second;
            }
        }

        ~PortListGuard()
        {
            if (port_exists)
            {
                gPortsOrch->m_portList[alias] = port;
            }
            else
            {
                gPortsOrch->m_portList.erase(alias);
            }
        }
    };

    class NeighOrchTest : public MockOrchTest
    {
    protected:
        void SetAndAssertMuxState(std::string interface, std::string state)
        {
            MuxCable *muxCable = m_MuxOrch->getMuxCable(interface);
            muxCable->setState(state);
            EXPECT_EQ(state, muxCable->getState());
        }

        void LearnNeighbor(std::string vlan, std::string ip, std::string mac)
        {
            Table neigh_table = Table(m_app_db.get(), APP_NEIGH_TABLE_NAME);
            string key = vlan + neigh_table.getTableNameSeparator() + ip;
            neigh_table.set(key, { { "neigh", mac }, { "family", "IPv4" } });
            gNeighOrch->addExistingData(&neigh_table);
            static_cast<Orch *>(gNeighOrch)->doTask();
            neigh_table.del(key);
        }

        void DeleteNeighbor(std::string vlan, std::string ip)
        {
            auto consumer = dynamic_cast<Consumer *>(gNeighOrch->getExecutor(APP_NEIGH_TABLE_NAME));
            ASSERT_NE(consumer, nullptr);
            string key = vlan + consumer->getConsumerTable()->getTableNameSeparator() + ip;
            consumer->addToSync({ key, DEL_COMMAND, {} });
            static_cast<Orch *>(gNeighOrch)->doTask(*consumer);
        }

        bool HasNeighResolveKey(std::string vlan, std::string ip)
        {
            Table resolve_table = Table(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME);
            std::vector<FieldValueTuple> fvs;
            return resolve_table.get(vlan + resolve_table.getTableNameSeparator() + ip, fvs);
        }

        FdbEntry Vlan1000FdbEntry(const string &mac)
        {
            Port vlan_port;
            gPortsOrch->getPort(VLAN_1000, vlan_port);

            FdbEntry fdb_entry;
            fdb_entry.mac = MacAddress(mac);
            fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
            fdb_entry.port_name = ETHERNET0;
            return fdb_entry;
        }

        void SendFdbEvent(sai_fdb_event_t type, const string &mac, const string &port_alias)
        {
            Port vlan_port;
            ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));
            Port port;
            ASSERT_TRUE(gPortsOrch->getPort(port_alias, port));
            ASSERT_NE(port.m_bridge_port_id, SAI_NULL_OBJECT_ID);

            sai_fdb_entry_t entry = {};
            entry.switch_id = gSwitchId;
            memcpy(entry.mac_address, MacAddress(mac).getMac(), sizeof(sai_mac_t));
            entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
            gFdbOrch->update(type, &entry, port.m_bridge_port_id, SAI_FDB_ENTRY_TYPE_DYNAMIC);
        }

        std::unique_ptr<Consumer> CreateVoqSystemNeighConsumer()
        {
            return std::unique_ptr<Consumer>(new Consumer(
                new swss::SubscriberStateTable(
                    m_chassis_app_db.get(),
                    CHASSIS_APP_SYSTEM_NEIGH_TABLE_NAME,
                    swss::TableConsumable::DEFAULT_POP_BATCH_SIZE,
                    0),
                gNeighOrch,
                CHASSIS_APP_SYSTEM_NEIGH_TABLE_NAME));
        }

        void AddVoqSystemNeighTask(Consumer &consumer, const string &alias)
        {
            string key = alias + consumer.getConsumerTable()->getTableNameSeparator() + TEST_IP;
            consumer.addToSync({ key, SET_COMMAND, { { "encap_index", "1" }, { "neigh", MAC1 } } });
        }

        void SetVoqInbandPortReady()
        {
            string inband_alias = "Vlan4094";
            Port inband_port;
            inband_port.m_alias = inband_alias;
            inband_port.m_type = Port::VLAN;
            gPortsOrch->m_portList[inband_alias] = inband_port;
            gPortsOrch->m_inbandPortName = inband_alias;
        }

        void AddRemoteSystemPort(const string &alias)
        {
            Port remote_system_port;
            remote_system_port.m_alias = alias;
            remote_system_port.m_type = Port::SYSTEM;
            remote_system_port.m_rif_id = SAI_NULL_OBJECT_ID;
            remote_system_port.m_system_port_info.alias = alias;
            remote_system_port.m_system_port_info.type = SAI_SYSTEM_PORT_TYPE_REMOTE;
            gPortsOrch->m_portList[alias] = remote_system_port;
        }

        void ApplyInitialConfigs()
        {
            Table port_table = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
            Table vlan_table = Table(m_app_db.get(), APP_VLAN_TABLE_NAME);
            Table vlan_member_table = Table(m_app_db.get(), APP_VLAN_MEMBER_TABLE_NAME);
            Table neigh_table = Table(m_app_db.get(), APP_NEIGH_TABLE_NAME);
            Table intf_table = Table(m_app_db.get(), APP_INTF_TABLE_NAME);
            Table fdb_table = Table(m_app_db.get(), APP_FDB_TABLE_NAME);
            Table vrf_table = Table(m_app_db.get(), APP_VRF_TABLE_NAME);

            auto ports = ut_helper::getInitialSaiPorts();
            port_table.set(ETHERNET0, ports[ETHERNET0]);
            port_table.set(ETHERNET4, ports[ETHERNET4]);
            port_table.set(ETHERNET8, ports[ETHERNET8]);
            port_table.set("PortConfigDone", { { "count", to_string(1) } });
            port_table.set("PortInitDone", { {} });

            vrf_table.set(VRF_3000, { {"NULL", "NULL"} });

            vlan_table.set(VLAN_1000, { { "admin_status", "up" },
                                        { "mtu", "9100" },
                                        { "mac", "00:aa:bb:cc:dd:ee" } });
            vlan_table.set(VLAN_2000, { { "admin_status", "up" },
                                        { "mtu", "9100" },
                                        { "mac", "aa:11:bb:22:cc:33" } });
            vlan_table.set(VLAN_3000, { { "admin_status", "up" },
                                        { "mtu", "9100" },
                                        { "mac", "99:ff:88:ee:77:dd" } });
            vlan_table.set(VLAN_4000, { { "admin_status", "up" },
                                        { "mtu", "9100" },
                                        { "mac", "99:ff:88:ee:77:dd" } });
            vlan_member_table.set(
                VLAN_1000 + vlan_member_table.getTableNameSeparator() + ETHERNET0,
                { { "tagging_mode", "untagged" } });

            vlan_member_table.set(
                VLAN_2000 + vlan_member_table.getTableNameSeparator() + ETHERNET4,
                { { "tagging_mode", "untagged" } });

            vlan_member_table.set(
                VLAN_3000 + vlan_member_table.getTableNameSeparator() + ETHERNET8,
                { { "tagging_mode", "untagged" } });

            vlan_member_table.set(
                VLAN_4000 + vlan_member_table.getTableNameSeparator() + ETHERNET12,
                { { "tagging_mode", "untagged" } });

            intf_table.set(VLAN_1000, { { "grat_arp", "enabled" },
                                        { "proxy_arp", "enabled" },
                                        { "mac_addr", "00:00:00:00:00:00" } });

            intf_table.set(VLAN_2000, { { "grat_arp", "enabled" },
                                        { "proxy_arp", "enabled" },
                                        { "mac_addr", "00:00:00:00:00:00" } });

            intf_table.set(VLAN_3000, { { "grat_arp", "enabled" },
                                        { "proxy_arp", "enabled" },
                                        { "vrf_name", VRF_3000 },
                                        { "mac_addr", "00:00:00:00:00:00" } });

            intf_table.set(VLAN_4000, { { "grat_arp", "enabled" },
                                        { "proxy_arp", "enabled" },
                                        { "vrf_name", VRF_3000 },
                                        { "mac_addr", "00:00:00:00:00:00" } });

            intf_table.set(
                VLAN_1000 + neigh_table.getTableNameSeparator() + "192.168.0.1/24", {
                                                                                        { "scope", "global" },
                                                                                        { "family", "IPv4" },
                                                                                    });

            intf_table.set(
                VLAN_2000 + neigh_table.getTableNameSeparator() + "192.168.2.1/24", {
                                                                                        { "scope", "global" },
                                                                                        { "family", "IPv4" },
                                                                                    });
            intf_table.set(
                VLAN_3000 + neigh_table.getTableNameSeparator() + "192.168.3.1/24", {
                                                                                        { "scope", "global" },
                                                                                        { "family", "IPv4" },
                                                                                    });

            intf_table.set(
                VLAN_4000 + neigh_table.getTableNameSeparator() + "192.168.3.1/24", {
                                                                                        { "scope", "global" },
                                                                                        { "family", "IPv4" },
                                                                                    });

            gPortsOrch->addExistingData(&port_table);
            gPortsOrch->addExistingData(&vlan_table);
            gPortsOrch->addExistingData(&vlan_member_table);
            static_cast<Orch *>(gPortsOrch)->doTask();

            gVrfOrch->addExistingData(&vrf_table);
            static_cast<Orch *>(gVrfOrch)->doTask();

            gIntfsOrch->addExistingData(&intf_table);
            static_cast<Orch *>(gIntfsOrch)->doTask();

            fdb_table.set(
                VLAN_1000 + fdb_table.getTableNameSeparator() + MAC1,
                { { "type", "dynamic" },
                  { "port", ETHERNET0 } });

            fdb_table.set(
                VLAN_2000 + fdb_table.getTableNameSeparator() + MAC2,
                { { "type", "dynamic" },
                  { "port", ETHERNET4 } });

            fdb_table.set(
                VLAN_1000 + fdb_table.getTableNameSeparator() + MAC3,
                { { "type", "dynamic" },
                  { "port", ETHERNET0 } });

            fdb_table.set(
                VLAN_3000 + fdb_table.getTableNameSeparator() + MAC4,
                { { "type", "dynamic" },
                  { "port", ETHERNET8 } });

            fdb_table.set(
                VLAN_4000 + fdb_table.getTableNameSeparator() + MAC5,
                { { "type", "dynamic" },
                  { "port", ETHERNET12 } });

            gFdbOrch->addExistingData(&fdb_table);
            static_cast<Orch *>(gFdbOrch)->doTask();
        }

        void PostSetUp() override
        {
            INIT_SAI_API_MOCK(neighbor);
            INIT_SAI_API_MOCK(next_hop);
            INIT_SAI_API_MOCK(route);
            MockSaiApis();
        }

        void PreTearDown() override
        {
            // The mock databases outlive the test.
            Table(m_app_db.get(), APP_VXLAN_EVPN_NVO_TABLE_NAME).del("nvo");
            Table(m_app_db.get(), APP_VXLAN_TUNNEL_TABLE_NAME).del("vtep");
            RestoreSaiApis();
            DEINIT_SAI_API_MOCK(route);
            DEINIT_SAI_API_MOCK(next_hop);
        }

        unique_ptr<EvpnNvoOrch> m_evpnNvoOrch;

        static NextHopKey DetourNextHop(const string &vtep = PEER_VTEP, const string &rmac = PEER_RMAC)
        {
            // RouteOrch's key for an EVPN route via the L3VNI's VLAN interface.
            return NextHopKey(IpAddress(vtep), "vniVlan200", MacAddress(rmac), L3VNI, true);
        }

        /* As fpmsyncd writes FRR's peers of the Ethernet Segment on a port, {vtep, router MAC};
           none deletes the entry. */
        void SetEsPeers(const string &port, const vector<pair<string, string>> &peers)
        {
            auto consumer = dynamic_cast<Consumer *>(gEvpnMhOrch->getExecutor(APP_EVPN_ES_PEER_TABLE_NAME));
            ASSERT_NE(consumer, nullptr);
            if (peers.empty())
            {
                consumer->addToSync({ port, DEL_COMMAND, {} });
            }
            else
            {
                string vteps, rmacs;
                for (const auto &peer : peers)
                {
                    vteps += (vteps.empty() ? "" : ",") + peer.first;
                    rmacs += (rmacs.empty() ? "" : ",") + peer.second;
                }
                consumer->addToSync({ port, SET_COMMAND, { { "vteps", vteps }, { "router_macs", rmacs } } });
            }
            static_cast<Orch *>(gEvpnMhOrch)->doTask(*consumer);
        }

        /* EVPN VTEP, the default VRF's L3VNI, the peer of every test port's ES and, unless told
           otherwise, the VXLAN next hop to the peer, held by an EVPN route as RouteOrch would. */
        void ConfigureEvpnMhDetour(bool with_peer = true, bool with_nexthop = true)
        {
            Table tunnel_table(m_app_db.get(), APP_VXLAN_TUNNEL_TABLE_NAME);
            tunnel_table.set("vtep", { { "src_ip", "10.1.0.32" } });
            m_VxlanTunnelOrch->addExistingData(&tunnel_table);
            static_cast<Orch *>(m_VxlanTunnelOrch)->doTask();

            m_evpnNvoOrch = make_unique<EvpnNvoOrch>(m_app_db.get(), APP_VXLAN_EVPN_NVO_TABLE_NAME);
            gDirectory.set(m_evpnNvoOrch.get());
            Table nvo_table(m_app_db.get(), APP_VXLAN_EVPN_NVO_TABLE_NAME);
            nvo_table.set("nvo", { { "source_vtep", "vtep" } });
            m_evpnNvoOrch->addExistingData(&nvo_table);
            static_cast<Orch *>(m_evpnNvoOrch.get())->doTask();
            ASSERT_NE(m_evpnNvoOrch->getEVPNVtep(), nullptr);

            gVrfOrch->vrf_vni_map_table_["default"] = L3VNI;
            gVrfOrch->l3vni_table_[L3VNI] = { 200, true };

            if (with_peer)
            {
                for (const auto &port : { ETHERNET0, ETHERNET4, ETHERNET8, PORTCHANNEL1, string("PortChannel2") })
                {
                    SetEsPeers(port, { { PEER_VTEP, PEER_RMAC } });
                }
            }
            if (with_nexthop)
            {
                gNeighOrch->m_syncdNextHops[DetourNextHop()] = { DETOUR_NH_ID, 1, 0 };
            }
        }

        /* As for a LAG: PortsOrch notifies with the new state and records it afterwards. */
        void PortDown(const string &alias, const string &vlan, const string &mac)
        {
            Port vlan_port;
            ASSERT_TRUE(gPortsOrch->getPort(vlan, vlan_port));
            FdbFlushUpdate update;
            ASSERT_TRUE(gPortsOrch->getPort(alias, update.port));
            update.port.m_oper_status = SAI_PORT_OPER_STATUS_DOWN;
            FdbEntry entry;
            entry.mac = MacAddress(mac);
            entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
            entry.port_name = alias;
            update.entries.push_back(entry);
            gNeighOrch->update(SUBJECT_TYPE_FDB_FLUSH_CHANGE, &update);
            gPortsOrch->m_portList[alias].m_oper_status = SAI_PORT_OPER_STATUS_DOWN;
        }

        void PortUp(const string &alias)
        {
            PortOperStateUpdate update;
            ASSERT_TRUE(gPortsOrch->getPort(alias, update.port));
            update.port.m_oper_status = SAI_PORT_OPER_STATUS_UP;
            update.operStatus = SAI_PORT_OPER_STATUS_UP;
            gNeighOrch->update(SUBJECT_TYPE_PORT_OPER_STATE_CHANGE, &update);
            gPortsOrch->m_portList[alias].m_oper_status = SAI_PORT_OPER_STATUS_UP;
        }

        /* A server's PortChannel as NeighOrch reads it: up, with one member that is not enabled. */
        void AddLag(const string &alias, const string &member)
        {
            Port lag(alias, Port::LAG);
            lag.m_oper_status = SAI_PORT_OPER_STATUS_UP;
            lag.m_members.insert(member);
            gPortsOrch->m_portList[alias] = lag;
        }

        /* As teamsyncd's LAG_MEMBER_TABLE status "enabled" does once PortsOrch has set the member. */
        void EnableLagMember(const string &lag_alias, const string &member)
        {
            Port lag, port;
            ASSERT_TRUE(gPortsOrch->getPort(lag_alias, lag));
            ASSERT_TRUE(gPortsOrch->getPort(member, port));
            gPortsOrch->setLagMemberEnabled(lag, port, true);
        }

        struct DetourRoute
        {
            sai_object_id_t vr_id = SAI_NULL_OBJECT_ID;
            sai_ip_prefix_t prefix = {};
            sai_object_id_t nh_id = SAI_NULL_OBJECT_ID;
        };

        void ExpectDetourRouteAdd(DetourRoute &route)
        {
            EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _))
                .WillOnce(Invoke([&route](const sai_route_entry_t *entry, uint32_t count, const sai_attribute_t *attrs) {
                    route.vr_id = entry->vr_id;
                    route.prefix = entry->destination;
                    for (uint32_t i = 0; i < count; i++)
                    {
                        if (attrs[i].id == SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID)
                        {
                            route.nh_id = attrs[i].value.oid;
                        }
                    }
                    return SAI_STATUS_SUCCESS;
                }));
        }

        static bool IsHostRoute(const sai_ip_prefix_t &prefix, const string &ip)
        {
            sai_ip_prefix_t expected = {};
            copy(expected, IpPrefix(ip));
            if (prefix.addr_family != expected.addr_family)
            {
                return false;
            }
            if (expected.addr_family == SAI_IP_ADDR_FAMILY_IPV4)
            {
                return prefix.addr.ip4 == expected.addr.ip4 && prefix.mask.ip4 == expected.mask.ip4;
            }
            return memcmp(prefix.addr.ip6, expected.addr.ip6, 16) == 0 &&
                   memcmp(prefix.mask.ip6, expected.mask.ip6, 16) == 0;
        }
    };

    TEST_F(NeighOrchTest, SystemNeighFromDifferentAsicOnSameHost)
    {
        VoqGlobalsGuard guard;
        gMySwitchType = "voq";
        gMyHostName = "Linecard1";
        gMyAsicName = "Asic0";
        gMultiAsicVoq = true;
        SetVoqInbandPortReady();

        auto consumer = CreateVoqSystemNeighConsumer();
        string remote_asic_alias = gMyHostName + "|Asic1|Ethernet999";
        PortListGuard port_guard(remote_asic_alias);
        AddRemoteSystemPort(remote_asic_alias);
        AddVoqSystemNeighTask(*consumer, remote_asic_alias);

        gNeighOrch->doVoqSystemNeighTask(*consumer);

        ASSERT_EQ(consumer->m_toSync.size(), 1u);
        EXPECT_EQ(kfvKey(consumer->m_toSync.begin()->second),
                  remote_asic_alias + consumer->getConsumerTable()->getTableNameSeparator() + TEST_IP);
    }

    TEST_F(NeighOrchTest, SystemNeighFromSameAsicOnSameHost)
    {
        VoqGlobalsGuard guard;
        gMySwitchType = "voq";
        gMyHostName = "Linecard1";
        gMyAsicName = "Asic0";
        gMultiAsicVoq = true;
        SetVoqInbandPortReady();

        auto consumer = CreateVoqSystemNeighConsumer();
        string local_asic_alias = gMyHostName + "|asic0|Ethernet999";
        AddVoqSystemNeighTask(*consumer, local_asic_alias);

        gNeighOrch->doVoqSystemNeighTask(*consumer);

        ASSERT_TRUE(consumer->m_toSync.empty());
    }

    TEST_F(NeighOrchTest, MultiVlanDuplicateNeighbor)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_2000, TEST_IP, MAC2);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 0);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN2000_NEIGH), 1);

        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC3);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN2000_NEIGH), 0);
    }

    TEST_F(NeighOrchTest, MultiVlanUnableToRemoveNeighbor)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
        NextHopKey nexthop = { TEST_IP, VLAN_1000 };
        gNeighOrch->m_syncdNextHops[nexthop].ref_count = 1;

        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        LearnNeighbor(VLAN_2000, TEST_IP, MAC2);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN2000_NEIGH), 0);
    }

    TEST_F(NeighOrchTest, MultiVlanDifferentVrfDuplicateNeighbor)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        LearnNeighbor(VLAN_3000, TEST_IP, MAC4);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN3000_NEIGH), 1);
    }

    TEST_F(NeighOrchTest, MultiVlanSameVrfDuplicateNeighbor)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_3000, TEST_IP, MAC4);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN3000_NEIGH), 1);

        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_4000, TEST_IP, MAC5);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN3000_NEIGH), 0);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN4000_NEIGH), 1);
    }

    TEST_F(NeighOrchTest, MultiVlanDuplicateNeighborMissingExistingVlanPort)
    {
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        gPortsOrch->m_portList.erase(VLAN_1000);
        LearnNeighbor(VLAN_2000, TEST_IP, MAC2);
    }

    TEST_F(NeighOrchTest, MultiVlanDuplicateNeighborMissingNewVlanPort)
    {
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        gPortsOrch->m_portList.erase(VLAN_2000);
        LearnNeighbor(VLAN_2000, TEST_IP, MAC2);
    }

    TEST_F(NeighOrchTest, SkipHostInterfaceUsb0)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        LearnNeighbor("usb0", TEST_IP, MAC1);
        /* Literal "usb0" can overload-resolve to NextHopKey(str, bool overlay) vs (str, str). */
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(NeighborEntry(TEST_IP, std::string("usb0"))), 0);
    }

    /* --- IPinIP tunnel NextHopKey tests --- */

    TEST(NextHopKeyTunnelTest, TunnelNextHopKeyConstructor)
    {
        IpAddress ip("10.1.0.32");
        NextHopKey nh(ip, string("MuxTunnel0"), true /*tunnel_nh*/, 0 /*tag*/);

        EXPECT_TRUE(nh.isTunnelNextHop());
        EXPECT_EQ(nh.ip_address, ip);
        EXPECT_EQ(nh.tunnel_name, "MuxTunnel0");
        EXPECT_EQ(nh.alias, "");
        EXPECT_EQ(nh.vni, 0u);
        EXPECT_FALSE(nh.isSrv6NextHop());
        EXPECT_FALSE(nh.isMplsNextHop());
    }

    TEST(NextHopKeyTunnelTest, TunnelNextHopKeyToStringRoundtrip)
    {
        IpAddress ip("192.168.1.1");
        NextHopKey original(ip, string("IPINIP_TUNNEL"), true /*tunnel_nh*/, 0 /*tag*/);

        string str = original.to_string();
        EXPECT_EQ(str, "tunnel:IPINIP_TUNNEL@192.168.1.1");

        NextHopKey parsed(str);
        EXPECT_TRUE(parsed.isTunnelNextHop());
        EXPECT_EQ(parsed.tunnel_name, "IPINIP_TUNNEL");
        EXPECT_EQ(parsed.ip_address, ip);
        EXPECT_EQ(original, parsed);
    }

    TEST(NextHopKeyTunnelTest, TunnelNextHopKeyComparison)
    {
        NextHopKey nh_a(IpAddress("10.0.0.1"), string("TunA"), true, 0);
        NextHopKey nh_b(IpAddress("10.0.0.1"), string("TunB"), true, 0);
        NextHopKey nh_same(IpAddress("10.0.0.1"), string("TunA"), true, 0);

        EXPECT_EQ(nh_a, nh_same);
        EXPECT_NE(nh_a, nh_b);

        NextHopKey regular_nh(IpAddress("10.0.0.1"), string("Ethernet0"));
        EXPECT_NE(nh_a, regular_nh);
    }

    TEST(NextHopKeyTunnelTest, TunnelNextHopKeyInvalidParseFails)
    {
        EXPECT_THROW(NextHopKey("tunnel:@10.0.0.1@extra"), std::invalid_argument);
        EXPECT_THROW(NextHopKey("tunnel:OnlyName"), std::invalid_argument);
    }

    // Multiple producers can register the same tunnel NH key; the entry
    // must survive until the last registrant unregisters.
    TEST_F(NeighOrchTest, IpinipTunnelNextHopMultiProducerRegistration)
    {
        IpAddress ip("10.2.0.1");
        NextHopKey nh(ip, string("MuxTunnel0"), true /*tunnel_nh*/, 0 /*tag*/);
        const sai_object_id_t tunnel_id = 0x5000;
        const sai_object_id_t oid = 0x1001;
        sai_object_id_t nh_id;

        // First producer registers the key: SAI object created.
        EXPECT_CALL(*mock_sai_next_hop_api, create_next_hop)
            .Times(1)
            .WillOnce(DoAll(SetArgPointee<0>(oid), Return(SAI_STATUS_SUCCESS)));
        EXPECT_EQ(gNeighOrch->addIpinipTunnelNextHop(nh, tunnel_id, nh_id), TunnelNhOpStatus::CREATED);
        EXPECT_EQ(nh_id, oid);
        ASSERT_EQ(gNeighOrch->m_syncdNextHops.count(nh), 1);
        EXPECT_EQ(gNeighOrch->m_syncdNextHops[nh].next_hop_id, oid);
        EXPECT_EQ(gNeighOrch->m_ipinipTunnelNextHopRegRefs[nh], 1u);

        // Second producer registers the same key: reused, no SAI call.
        EXPECT_CALL(*mock_sai_next_hop_api, create_next_hop).Times(0);
        EXPECT_EQ(gNeighOrch->addIpinipTunnelNextHop(nh, tunnel_id, nh_id), TunnelNhOpStatus::REUSED);
        EXPECT_EQ(nh_id, oid);
        EXPECT_EQ(gNeighOrch->m_ipinipTunnelNextHopRegRefs[nh], 2u);

        // First producer tears down: entry must survive, no SAI call.
        EXPECT_CALL(*mock_sai_next_hop_api, remove_next_hop).Times(0);
        EXPECT_EQ(gNeighOrch->removeIpinipTunnelNextHop(nh), TunnelNhOpStatus::OTHER_REGISTRANTS_REMAIN);
        EXPECT_EQ(gNeighOrch->m_syncdNextHops.count(nh), 1);
        EXPECT_EQ(gNeighOrch->m_ipinipTunnelNextHopRegRefs[nh], 1u);

        // Last producer tears down: SAI object deleted, entry erased.
        EXPECT_CALL(*mock_sai_next_hop_api, remove_next_hop)
            .Times(1)
            .WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_EQ(gNeighOrch->removeIpinipTunnelNextHop(nh), TunnelNhOpStatus::REMOVED);
        EXPECT_EQ(gNeighOrch->m_syncdNextHops.count(nh), 0);
        EXPECT_EQ(gNeighOrch->m_ipinipTunnelNextHopRegRefs.count(nh), 0);

        // Removing an already-gone key is idempotent and touches no SAI object.
        EXPECT_CALL(*mock_sai_next_hop_api, remove_next_hop).Times(0);
        EXPECT_EQ(gNeighOrch->removeIpinipTunnelNextHop(nh), TunnelNhOpStatus::REMOVED);
    }

    // create_next_hop() failing on first registration must leave nothing
    // registered, so the caller's normal retry path can safely call again.
    TEST_F(NeighOrchTest, IpinipTunnelNextHopCreateFailureIsRetryable)
    {
        IpAddress ip("10.2.0.2");
        NextHopKey nh(ip, string("MuxTunnel0"), true /*tunnel_nh*/, 0 /*tag*/);
        const sai_object_id_t tunnel_id = 0x5000;
        const sai_object_id_t oid = 0x1002;
        sai_object_id_t nh_id;

        EXPECT_CALL(*mock_sai_next_hop_api, create_next_hop)
            .Times(1)
            .WillOnce(Return(SAI_STATUS_FAILURE));
        EXPECT_EQ(gNeighOrch->addIpinipTunnelNextHop(nh, tunnel_id, nh_id), TunnelNhOpStatus::SAI_FAILED);
        EXPECT_EQ(gNeighOrch->m_syncdNextHops.count(nh), 0);
        EXPECT_EQ(gNeighOrch->m_ipinipTunnelNextHopRegRefs.count(nh), 0);

        // Retry succeeds.
        EXPECT_CALL(*mock_sai_next_hop_api, create_next_hop)
            .Times(1)
            .WillOnce(DoAll(SetArgPointee<0>(oid), Return(SAI_STATUS_SUCCESS)));
        EXPECT_EQ(gNeighOrch->addIpinipTunnelNextHop(nh, tunnel_id, nh_id), TunnelNhOpStatus::CREATED);
        EXPECT_EQ(nh_id, oid);

        // Cleanup.
        EXPECT_CALL(*mock_sai_next_hop_api, remove_next_hop)
            .Times(1)
            .WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_EQ(gNeighOrch->removeIpinipTunnelNextHop(nh), TunnelNhOpStatus::REMOVED);
    }

    TEST_F(NeighOrchTest, ProcessFDBAdd_EnableNeighbor)
    {
        // Setup: Learn a neighbor first
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        // Disable the neighbor to simulate it being disabled
        EXPECT_TRUE(gNeighOrch->disableNeighbor(VLAN1000_NEIGH));
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));

        // Create FDB entry to trigger processFDBAdd
        Port vlan_port;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));

        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBAdd - should re-enable the neighbor
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        gNeighOrch->processFDBAdd(fdb_entry);

        // Verify neighbor is enabled
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, ProcessFDBAdd_InvalidVlanId)
    {
        // Setup: Learn a neighbor first
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        // Create FDB entry with invalid VLAN ID
        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = 0x999999; // Invalid VLAN ID
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBAdd with invalid VLAN - should not crash or affect neighbors
        gNeighOrch->processFDBAdd(fdb_entry);

        // Verify neighbor state unchanged
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, ProcessFDBDelete_DisableNeighbor)
    {
        // Setup: Learn a neighbor first
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));

        // Create FDB entry to trigger processFDBDelete
        Port vlan_port;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));

        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBDelete - should disable the neighbor
        gNeighOrch->processFDBDelete(fdb_entry);

        // Verify neighbor is disabled but still in cache
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
    }

    TEST_F(NeighOrchTest, ProcessFDBDelete_NoMatchingNeighbor)
    {
        // Setup: Learn a neighbor with MAC1
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        // Create FDB entry with different MAC
        Port vlan_port;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));

        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC2); // Different MAC
        fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBDelete with non-matching MAC - should not affect neighbor
        gNeighOrch->processFDBDelete(fdb_entry);

        // Verify neighbor state unchanged
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourRoutesHostToPeerWhilePortIsDown)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        ConfigureEvpnMhDetour();

        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_EQ(route.vr_id, gVirtualRouterId);
        EXPECT_TRUE(IsHostRoute(route.prefix, TEST_IP));
        EXPECT_EQ(route.nh_id, DETOUR_NH_ID);
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 2);

        // An update of the neighbor while it is detoured stays out of hardware.
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC3);
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_EQ(gNeighOrch->m_syncdNeighbors[VLAN1000_NEIGH].mac, MacAddress(MAC3));
        Table(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME).del(VLAN_1000 + ":" + TEST_IP);

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        PortUp(ETHERNET0);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 1);
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourRoutesIpv6HostButNotLinkLocal)
    {
        const string ip6 = "2001:db8::10";
        const string ll = "fe80::10";
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(2);
        LearnNeighbor(VLAN_1000, ip6, MAC1);
        LearnNeighbor(VLAN_1000, ll, MAC1);
        ConfigureEvpnMhDetour();

        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(NeighborEntry(ip6, VLAN_1000)), 1u);
        EXPECT_TRUE(IsHostRoute(route.prefix, ip6));
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(NeighborEntry(ll, VLAN_1000)), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(NeighborEntry(ll, VLAN_1000)));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourEndsOnLocalRelearn)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        PortDown(ETHERNET0, VLAN_1000, MAC1);
        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);

        // The MAC is learned again on a live port.
        gPortsOrch->m_portList[ETHERNET0].m_oper_status = SAI_PORT_OPER_STATUS_UP;
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        gNeighOrch->processFDBAdd(Vlan1000FdbEntry(MAC1));

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourRouteFailureRestoresNeighborOnce)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();

        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).WillOnce(Return(SAI_STATUS_FAILURE));
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 1);
    }

    TEST_F(NeighOrchTest, EvpnMhDetourOutlivesNeighborUntilPortUp)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        // The kernel gives up on the host here; the peer still delivers to it.
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).Times(0);
        DeleteNeighbor(VLAN_1000, TEST_IP);
        EXPECT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 0u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        PortUp(ETHERNET0);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 1);
    }

    TEST_F(NeighOrchTest, EvpnMhDetourStartsForNeighborAddedOnDownPort)
    {
        ConfigureEvpnMhDetour();
        gPortsOrch->m_portList[ETHERNET0].m_oper_status = SAI_PORT_OPER_STATUS_DOWN;

        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].port, ETHERNET0);
        EXPECT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1u);
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_TRUE(IsHostRoute(route.prefix, TEST_IP));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourEndsWhenPortLeavesVlan)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        PortDown(ETHERNET0, VLAN_1000, MAC1);
        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);

        VlanMemberUpdate update;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, update.vlan));
        ASSERT_TRUE(gPortsOrch->getPort(ETHERNET0, update.member));
        update.add = false;
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        gNeighOrch->update(SUBJECT_TYPE_VLAN_MEMBER_CHANGE, &update);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 1);
    }

    TEST_F(NeighOrchTest, EvpnMhDetourNeedsPeer)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour(false);

        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        ASSERT_EQ(gNeighOrch->m_evpnMhPending.count(VLAN1000_NEIGH), 1u);
        EXPECT_EQ(gNeighOrch->m_evpnMhPending[VLAN1000_NEIGH], ETHERNET0);
    }

    TEST_F(NeighOrchTest, EvpnMhDetourStartsOnceFrrNamesAPeer)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour(false);
        PortDown(ETHERNET0, VLAN_1000, MAC1);
        ASSERT_EQ(gNeighOrch->m_evpnMhPending.count(VLAN1000_NEIGH), 1u);

        // Another port's peers do not start it.
        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).Times(0);
        SetEsPeers(ETHERNET4, { { PEER_VTEP, PEER_RMAC } });
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);

        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        SetEsPeers(ETHERNET0, { { PEER_VTEP, PEER_RMAC } });

        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_EQ(gNeighOrch->m_evpnMhPending.size(), 0u);
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_TRUE(IsHostRoute(route.prefix, TEST_IP));
        EXPECT_EQ(route.nh_id, DETOUR_NH_ID);

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        PortUp(ETHERNET0);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhPendingDetourEndsWithPortUp)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour(false);
        PortDown(ETHERNET0, VLAN_1000, MAC1);
        ASSERT_EQ(gNeighOrch->m_evpnMhPending.count(VLAN1000_NEIGH), 1u);
        Table(m_app_db.get(), APP_NEIGH_RESOLVE_TABLE_NAME).del(VLAN_1000 + ":" + TEST_IP);

        PortUp(ETHERNET0);
        EXPECT_EQ(gNeighOrch->m_evpnMhPending.size(), 0u);
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));

        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        SetEsPeers(ETHERNET0, { { PEER_VTEP, PEER_RMAC } });
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourSpreadsHostsOverPeers)
    {
        // FNV-1a picks the second peer by VTEP for 10.10.10.10 and the first for 10.10.10.11.
        const string ip2 = "10.10.10.11";
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(2);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        LearnNeighbor(VLAN_1000, ip2, MAC1);
        ConfigureEvpnMhDetour(false);
        gNeighOrch->m_syncdNextHops[DetourNextHop(PEER2_VTEP, PEER2_RMAC)] = { DETOUR_NH2_ID, 1, 0 };
        // Listed out of order: the choice follows the VTEPs, not FRR's order.
        SetEsPeers(ETHERNET0, { { PEER2_VTEP, PEER2_RMAC }, { PEER_VTEP, PEER_RMAC } });

        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _))
            .Times(2)
            .WillRepeatedly(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(2);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.size(), 2u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].nexthop, DetourNextHop(PEER2_VTEP, PEER2_RMAC));
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[NeighborEntry(ip2, VLAN_1000)].nexthop, DetourNextHop());
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 2);
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop(PEER2_VTEP, PEER2_RMAC)), 2);
    }

    static sai_object_id_t s_movedNextHop = SAI_NULL_OBJECT_ID;
    static uint32_t s_routeMoves = 0;

    static sai_status_t RecordRouteMove(const sai_route_entry_t *, const sai_attribute_t *attr)
    {
        if (attr->id == SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID)
        {
            s_movedNextHop = attr->value.oid;
        }
        s_routeMoves++;
        return SAI_STATUS_SUCCESS;
    }

    TEST_F(NeighOrchTest, EvpnMhDetourMovesOnlyWhenItsPeerLeaves)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        gNeighOrch->m_syncdNextHops[DetourNextHop(PEER2_VTEP, PEER2_RMAC)] = { DETOUR_NH2_ID, 1, 0 };
        sai_route_api->set_route_entry_attribute = RecordRouteMove;
        s_routeMoves = 0;

        DetourRoute route;
        ExpectDetourRouteAdd(route);
        PortDown(ETHERNET0, VLAN_1000, MAC1);
        ASSERT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].nexthop, DetourNextHop());

        // A second peer joins: the host would hash to it, but its detour stays where it is.
        SetEsPeers(ETHERNET0, { { PEER_VTEP, PEER_RMAC }, { PEER2_VTEP, PEER2_RMAC } });
        EXPECT_EQ(s_routeMoves, 0u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].nexthop, DetourNextHop());

        // Its peer leaves: the route moves to the other one before the old next hop goes.
        SetEsPeers(ETHERNET0, { { PEER2_VTEP, PEER2_RMAC } });
        EXPECT_EQ(s_routeMoves, 1u);
        EXPECT_EQ(s_movedNextHop, DETOUR_NH2_ID);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].nexthop, DetourNextHop(PEER2_VTEP, PEER2_RMAC));
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 1);
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop(PEER2_VTEP, PEER2_RMAC)), 2);

        // The peer comes back with a new router MAC: a different next hop, so the route moves.
        const NextHopKey new_rmac = DetourNextHop(PEER2_VTEP, PEER_RMAC);
        gNeighOrch->m_syncdNextHops[new_rmac] = { DETOUR_NH_ID + 2, 1, 0 };
        SetEsPeers(ETHERNET0, { { PEER2_VTEP, PEER_RMAC } });
        EXPECT_EQ(s_routeMoves, 2u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].nexthop, new_rmac);

        // No peer left: nothing else reaches the host, so the detour stays.
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).Times(0);
        SetEsPeers(ETHERNET0, {});
        EXPECT_EQ(s_routeMoves, 2u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_TRUE(gEvpnMhOrch->getEsPeers(ETHERNET0).empty());
    }

    static sai_status_t FailRouteMove(const sai_route_entry_t *, const sai_attribute_t *)
    {
        return SAI_STATUS_FAILURE;
    }

    TEST_F(NeighOrchTest, EvpnMhDetourKeepsRouteWhenMoveFails)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        gNeighOrch->m_syncdNextHops[DetourNextHop(PEER2_VTEP, PEER2_RMAC)] = { DETOUR_NH2_ID, 1, 0 };
        sai_route_api->set_route_entry_attribute = FailRouteMove;

        DetourRoute route;
        ExpectDetourRouteAdd(route);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        SetEsPeers(ETHERNET0, { { PEER2_VTEP, PEER2_RMAC } });
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours[VLAN1000_NEIGH].nexthop, DetourNextHop());
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 2);
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop(PEER2_VTEP, PEER2_RMAC)), 1);
    }

    TEST_F(NeighOrchTest, EvpnMhDetourNeedsActiveVtepToCreateNextHop)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour(true, false);
        ASSERT_FALSE(m_evpnNvoOrch->getEVPNVtep()->isActive());

        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(0);
        PortDown(ETHERNET0, VLAN_1000, MAC1);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_FALSE(gNeighOrch->hasNextHop(DetourNextHop()));
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourSkipsVrfWithoutL3Vni)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_3000, TEST_IP, MAC4);
        ConfigureEvpnMhDetour();

        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).Times(0);
        PortDown(ETHERNET8, VLAN_3000, MAC4);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN3000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourNotOnFlushWithPortUp)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();

        // A VLAN member removal flushes too, with the port still up.
        FdbFlushUpdate update;
        ASSERT_TRUE(gPortsOrch->getPort(ETHERNET0, update.port));
        update.port.m_oper_status = SAI_PORT_OPER_STATUS_UP;
        update.entries.push_back(Vlan1000FdbEntry(MAC1));
        EXPECT_CALL(*mock_sai_route_api, create_route_entry(_, _, _)).Times(0);
        gNeighOrch->update(SUBJECT_TYPE_FDB_FLUSH_CHANGE, &update);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.size(), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourOnLagWaitsForAnEnabledMember)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        AddLag(PORTCHANNEL1, ETHERNET4);
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        PortDown(PORTCHANNEL1, VLAN_1000, MAC1);
        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);

        // The LAG is up before teamsyncd enables its member, and drops what it is given until then.
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        PortUp(PORTCHANNEL1);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        EnableLagMember(PORTCHANNEL1, ETHERNET4);

        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_EQ(gNeighOrch->getNextHopRefCount(DetourNextHop()), 1);
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourOnLagEndsAtUpOnceAMemberIsEnabled)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        AddLag(PORTCHANNEL1, ETHERNET4);
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        PortDown(PORTCHANNEL1, VLAN_1000, MAC1);

        // The member is enabled while the LAG still reads down: the LAG's up ends the detour.
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).Times(0);
        EnableLagMember(PORTCHANNEL1, ETHERNET4);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        PortUp(PORTCHANNEL1);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhPortForwardsNeedsAnEnabledLagMember)
    {
        AddLag(PORTCHANNEL1, ETHERNET4);
        Port lag;
        ASSERT_TRUE(gPortsOrch->getPort(PORTCHANNEL1, lag));
        EXPECT_FALSE(gNeighOrch->evpnMhPortForwards(lag));

        EnableLagMember(PORTCHANNEL1, ETHERNET4);
        EXPECT_TRUE(gPortsOrch->hasEnabledLagMember(lag));
        EXPECT_TRUE(gNeighOrch->evpnMhPortForwards(lag));
        lag.m_oper_status = SAI_PORT_OPER_STATUS_DOWN;
        EXPECT_FALSE(gNeighOrch->evpnMhPortForwards(lag));

        Port port;
        ASSERT_TRUE(gPortsOrch->getPort(ETHERNET0, port));
        port.m_oper_status = SAI_PORT_OPER_STATUS_UP;
        EXPECT_TRUE(gNeighOrch->evpnMhPortForwards(port));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourOnLagSurvivesRelearnUntilAMemberIsEnabled)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        AddLag(PORTCHANNEL1, ETHERNET4);
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        PortDown(PORTCHANNEL1, VLAN_1000, MAC1);

        // The LAG is up and learns the MAC again before its member is enabled.
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        PortUp(PORTCHANNEL1);
        FdbEntry fdb_entry = Vlan1000FdbEntry(MAC1);
        fdb_entry.port_name = PORTCHANNEL1;
        gNeighOrch->processFDBAdd(fdb_entry);
        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        EnableLagMember(PORTCHANNEL1, ETHERNET4);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, EvpnMhDetourFollowsRelearnToLagWithoutEnabledMember)
    {
        const string portchannel2 = "PortChannel2";
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ConfigureEvpnMhDetour();
        AddLag(PORTCHANNEL1, ETHERNET4);
        AddLag(portchannel2, ETHERNET8);
        DetourRoute route;
        ExpectDetourRouteAdd(route);
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        PortDown(PORTCHANNEL1, VLAN_1000, MAC1);

        // The host moved to another LAG, which is up but has no enabled member yet.
        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).Times(0);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        FdbEntry fdb_entry = Vlan1000FdbEntry(MAC1);
        fdb_entry.port_name = portchannel2;
        gNeighOrch->processFDBAdd(fdb_entry);
        ASSERT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 1u);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.at(VLAN1000_NEIGH).port, portchannel2);

        EXPECT_CALL(*mock_sai_route_api, remove_route_entry(_)).WillOnce(Return(SAI_STATUS_SUCCESS));
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        EnableLagMember(portchannel2, ETHERNET8);
        EXPECT_EQ(gNeighOrch->m_evpnMhDetours.count(VLAN1000_NEIGH), 0u);
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_TriggerArpResolution)
    {
        // Setup: Learn a neighbor first
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        // Create FDB entry to trigger processFDBResolve
        Port vlan_port;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));

        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBResolve - should trigger ARP resolution
        gNeighOrch->processFDBResolve(fdb_entry);

        // Verify neighbor entry is still present (ARP resolve doesn't remove it)
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_ClearedWhenNeighborReported)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        testing_db::resetOperationCounters();

        gNeighOrch->processFDBResolve(Vlan1000FdbEntry(MAC1));
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_EQ(testing_db::getProducerSetCount(APP_NEIGH_RESOLVE_TABLE_NAME), 1u);

        // The kernel reports the neighbor with the same MAC once it is refreshed
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(0);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        EXPECT_FALSE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_EQ(testing_db::getProducerDelCount(APP_NEIGH_RESOLVE_TABLE_NAME), 1u);
        EXPECT_TRUE(gNeighOrch->m_neighborToRefresh.empty());
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));

        // Later updates for the neighbor do not touch the resolve table
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        EXPECT_EQ(testing_db::getProducerDelCount(APP_NEIGH_RESOLVE_TABLE_NAME), 1u);
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_ClearedWhenNeighborMacChanges)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        gNeighOrch->processFDBResolve(Vlan1000FdbEntry(MAC1));
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));

        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(::testing::AnyNumber());
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry).Times(::testing::AnyNumber());
        LearnNeighbor(VLAN_1000, TEST_IP, MAC3);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors[VLAN1000_NEIGH].mac, MacAddress(MAC3));

        EXPECT_FALSE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_TRUE(gNeighOrch->m_neighborToRefresh.empty());
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_ClearedWhenNeighborRemoved)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        gNeighOrch->processFDBResolve(Vlan1000FdbEntry(MAC1));
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));

        // The refresh failed and the kernel deleted the neighbor
        EXPECT_CALL(*mock_sai_neighbor_api, remove_neighbor_entry);
        DeleteNeighbor(VLAN_1000, TEST_IP);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 0);

        EXPECT_FALSE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_TRUE(gNeighOrch->m_neighborToRefresh.empty());
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_DisableKeepsRefreshPending)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        gNeighOrch->processFDBResolve(Vlan1000FdbEntry(MAC1));
        EXPECT_TRUE(gNeighOrch->disableNeighbor(VLAN1000_NEIGH));

        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_EQ(gNeighOrch->m_neighborToRefresh.count(VLAN1000_NEIGH), 1u);
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_KeepsPendingNextHopResolve)
    {
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        // A route asked for the same neighbor; that request owns the shared key
        gNeighOrch->m_neighborToResolve.insert(VLAN1000_NEIGH);
        gNeighOrch->processFDBResolve(Vlan1000FdbEntry(MAC1));
        testing_db::resetOperationCounters();

        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);

        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_EQ(testing_db::getProducerDelCount(APP_NEIGH_RESOLVE_TABLE_NAME), 0u);
        EXPECT_TRUE(gNeighOrch->m_neighborToRefresh.empty());
        gNeighOrch->m_neighborToResolve.erase(VLAN1000_NEIGH);
    }

    TEST_F(NeighOrchTest, FdbAgeOutThenRelearnResolvesOnceAndClears)
    {
        const string HOST_MAC = "62:f9:65:10:2f:0a";

        // FdbOrch drops a learn on a port that is oper down
        Port eth0;
        ASSERT_TRUE(gPortsOrch->getPort(ETHERNET0, eth0));
        eth0.m_oper_status = SAI_PORT_OPER_STATUS_UP;
        gPortsOrch->setPort(ETHERNET0, eth0);

        SendFdbEvent(SAI_FDB_EVENT_LEARNED, HOST_MAC, ETHERNET0);
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, HOST_MAC);
        testing_db::resetOperationCounters();

        // A station move reported as an age-out of the old entry plus a new learn
        SendFdbEvent(SAI_FDB_EVENT_AGED, HOST_MAC, ETHERNET0);
        SendFdbEvent(SAI_FDB_EVENT_LEARNED, HOST_MAC, ETHERNET0);

        EXPECT_EQ(testing_db::getProducerSetCount(APP_NEIGH_RESOLVE_TABLE_NAME), 1u);
        EXPECT_TRUE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));

        LearnNeighbor(VLAN_1000, TEST_IP, HOST_MAC);

        EXPECT_FALSE(HasNeighResolveKey(VLAN_1000, TEST_IP));
        EXPECT_EQ(testing_db::getProducerSetCount(APP_NEIGH_RESOLVE_TABLE_NAME), 1u);
        EXPECT_TRUE(gNeighOrch->m_neighborToRefresh.empty());
    }

    TEST_F(NeighOrchTest, ProcessFDBResolve_InvalidVlanId)
    {
        // Setup: Learn a neighbor first
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        // Create FDB entry with invalid VLAN ID
        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = 0x888888; // Invalid VLAN ID
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBResolve with invalid VLAN - should not crash
        gNeighOrch->processFDBResolve(fdb_entry);

        // Verify neighbor state unchanged
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
    }

    TEST_F(NeighOrchTest, ProcessFDBFunctions_MultipleNeighborsOnSameVlan)
    {
        const string TEST_IP2 = "10.10.10.11";
        const NeighborEntry VLAN1000_NEIGH2 = NeighborEntry(TEST_IP2, VLAN_1000);

        // Setup: Learn two neighbors on the same VLAN
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry).Times(2);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        LearnNeighbor(VLAN_1000, TEST_IP2, MAC3);

        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH2), 1);

        // Create FDB entry for first neighbor's MAC
        Port vlan_port;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));

        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBDelete - should only affect the matching neighbor
        gNeighOrch->processFDBDelete(fdb_entry);

        // Verify only first neighbor is disabled, second remains enabled
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH2));
    }

    TEST_F(NeighOrchTest, ProcessFDBFunctions_DifferentVlansSameMac)
    {
        // Setup: Learn neighbors on different VLANs with different MACs
        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_1000, TEST_IP, MAC1);
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN1000_NEIGH), 1);

        EXPECT_CALL(*mock_sai_neighbor_api, create_neighbor_entry);
        LearnNeighbor(VLAN_2000, TEST_IP, MAC2); // Different MAC, different VLAN
        ASSERT_EQ(gNeighOrch->m_syncdNeighbors.count(VLAN2000_NEIGH), 1);

        // Create FDB entry for VLAN_1000
        Port vlan_port;
        ASSERT_TRUE(gPortsOrch->getPort(VLAN_1000, vlan_port));

        FdbEntry fdb_entry;
        fdb_entry.mac = MacAddress(MAC1);
        fdb_entry.bv_id = vlan_port.m_vlan_info.vlan_oid;
        fdb_entry.port_name = ETHERNET0;

        // Test processFDBDelete - should only affect VLAN_1000 neighbor
        gNeighOrch->processFDBDelete(fdb_entry);

        // Verify only VLAN_1000 neighbor is disabled, VLAN_2000 remains enabled
        EXPECT_FALSE(gNeighOrch->isHwConfigured(VLAN1000_NEIGH));
        EXPECT_TRUE(gNeighOrch->isHwConfigured(VLAN2000_NEIGH));
    }
}
