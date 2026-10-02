/**
 * @file macsync_ut.cpp
 * @brief Unit tests for MAC synchronization over the FPM channel.
 *
 * The cases here are deliberately shaped around defects that a build cannot
 * catch: every one of them produces a plausible-looking but wrong
 * APP_VXLAN_FDB_TABLE entry rather than a crash or a link error.
 */

#include "table.h"
#include "schema.h"
#include "redisutility.h"
#include "mock_table.h"

#include <gtest/gtest.h>

#include <net/if.h>

#include <cstring>
#include <vector>

#include <linux/if_ether.h>
#include <linux/neighbour.h>
#include <linux/nexthop.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define private public
#include "fpmsyncd/macsync.h"
#undef private

#include "fpmsyncd/routesync.h"

using namespace swss;

#ifndef NDA_SRC_VNI
#define NDA_SRC_VNI 11
#endif

#ifndef NDA_PROTOCOL
#define NDA_PROTOCOL 12
#endif

/* Present only on newer kernel headers. */
#ifndef NTF_STICKY
#define NTF_STICKY 0x40
#endif

namespace {

constexpr uint16_t TEST_VLAN = 100;
constexpr uint32_t TEST_VNI = 20100;
const uint8_t TEST_MAC[ETH_ALEN] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
const char *TEST_KEY = "Vlan100:00:11:22:33:44:55";

}

class MacSyncTest : public ::testing::Test
{
public:
    void SetUp() override
    {
        testing_db::reset();
        m_appDb = std::make_shared<DBConnector>("APPL_DB", 0);
        m_stateDb = std::make_shared<DBConnector>("STATE_DB", 0);
        m_cfgDb = std::make_shared<DBConnector>("CONFIG_DB", 0);
        m_pipeline = std::make_shared<RedisPipeline>(m_appDb.get());
        m_macSync = std::make_unique<MacSync>(m_pipeline.get(), m_stateDb.get(),
                                              m_cfgDb.get());
        /* CONFIG_DB is not populated under the mock, so drive the mode directly. */
        m_macSync->m_fpmMode = true;

        /* A ready orchagent is the normal case, so the end-of-replay marker is
         * not gated in most tests; the gate itself is covered separately. */
        setPortInitDone();

        /* Needed to exercise the real dispatch path rather than calling the
         * handler directly; onMsgRaw filters message types before MacSync. */
        m_routeSync = std::make_unique<RouteSync>(m_pipeline.get());
        m_routeSync->setMacSync(m_macSync.get());
    }

    void TearDown() override
    {
        m_routeSync.reset();
        m_macSync.reset();
        m_pipeline.reset();
    }

    void setPortInitDone()
    {
        Table portTable(m_appDb.get(), APP_PORT_TABLE_NAME);
        portTable.set("PortInitDone", std::vector<FieldValueTuple>{{"lanes", "0"}});
    }

    void clearPortInitDone()
    {
        Table portTable(m_appDb.get(), APP_PORT_TABLE_NAME);
        portTable.del("PortInitDone");
    }

    /* fpmsyncd starting in fpm mode with what APPL_DB and STATE_DB hold now. */
    void startInFpmMode()
    {
        Table fdbSync(m_cfgDb.get(), CFG_FDB_SYNC_TABLE_NAME);
        fdbSync.set("global", std::vector<FieldValueTuple>{{"mac_sync_mode", "fpm"}});
        m_macSync = std::make_unique<MacSync>(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
        m_routeSync->setMacSync(m_macSync.get());
    }

    /* Builds an AF_BRIDGE neighbour message of the shape zebra emits. */
    struct MacMsg
    {
        struct nlmsghdr n;
        struct ndmsg ndm;
        char buf[256];
    };

    void buildMacMsg(MacMsg& req, uint16_t nlmsgType, uint16_t state)
    {
        memset(&req, 0, sizeof(req));
        req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
        req.n.nlmsg_type = nlmsgType;
        req.ndm.ndm_family = AF_BRIDGE;
        req.ndm.ndm_state = state;
        req.ndm.ndm_flags = NTF_MASTER | NTF_EXT_LEARNED;
        addAttr(req, NDA_LLADDR, TEST_MAC, ETH_ALEN);
    }

    void addAttr(MacMsg& req, int type, const void *data, size_t alen)
    {
        size_t len = RTA_LENGTH(alen);
        struct rtattr *rta =
            (struct rtattr *)(void *)(((char *)&req.n) + NLMSG_ALIGN(req.n.nlmsg_len));
        rta->rta_type = (unsigned short)type;
        rta->rta_len = (unsigned short)len;
        memcpy(RTA_DATA(rta), data, alen);
        req.n.nlmsg_len = (uint32_t)(NLMSG_ALIGN(req.n.nlmsg_len) + RTA_ALIGN(len));
    }

    void addVlan(MacMsg& req, uint16_t vlan) { addAttr(req, NDA_VLAN, &vlan, sizeof(vlan)); }
    void addSrcVni(MacMsg& req, uint32_t vni) { addAttr(req, NDA_SRC_VNI, &vni, sizeof(vni)); }
    void addNhgId(MacMsg& req, uint32_t nhid) { addAttr(req, NDA_NH_ID, &nhid, sizeof(nhid)); }

    void addVtep(MacMsg& req, const char *ip)
    {
        struct in_addr addr;
        inet_pton(AF_INET, ip, &addr);
        addAttr(req, NDA_DST, &addr, sizeof(addr));
    }

    /* Where the next attribute goes, so a test can corrupt it once added. */
    struct rtattr *nextAttr(MacMsg& req)
    {
        return (struct rtattr *)(void *)(((char *)&req.n) + NLMSG_ALIGN(req.n.nlmsg_len));
    }

    void feed(MacMsg& req, MacSync *macSync = nullptr)
    {
        int len = (int)(req.n.nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg)));
        (macSync ? macSync : m_macSync.get())->onMacMsg(&req.n, len);
    }

    /* Delivers through RouteSync so the message-type filter is exercised. */
    void feedRaw(MacMsg& req)
    {
        m_routeSync->onMsgRaw(&req.n);
    }

    bool getEntry(const std::string& key, std::vector<FieldValueTuple>& values)
    {
        Table table(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
        return table.get(key, values);
    }

    /* Writes where fdborch would, so the replay path is exercised as it runs in
     * fpmsyncd rather than by priming the in-memory map. */
    void seedStateFdb(const std::string& key, const std::string& port, bool isStatic)
    {
        Table table(m_stateDb.get(), STATE_FDB_TABLE_NAME);
        std::vector<FieldValueTuple> values = {
            {"port", port},
            {"type", isStatic ? "static" : "dynamic"},
        };
        table.set(key, values);
    }

    std::string fieldValue(const std::vector<FieldValueTuple>& values,
                           const std::string& field)
    {
        auto v = swss::fvsGetValue(values, field);
        return v.has_value() ? *v : std::string();
    }

    /* Builds the nexthop message zebra emits for an Ethernet Segment. */
    struct NhgMsg
    {
        struct nlmsghdr n;
        struct nhmsg nhm;
        char buf[256];
    };

    void buildNhgMsg(NhgMsg& req, uint16_t nlmsgType, uint32_t id, bool fdb = true)
    {
        memset(&req, 0, sizeof(req));
        req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg));
        req.n.nlmsg_type = nlmsgType;
        req.nhm.nh_family = AF_UNSPEC;
        addNhgAttr(req, NHA_ID, &id, sizeof(id));
        if (fdb)
        {
            addNhgAttr(req, NHA_FDB, nullptr, 0);
        }
    }

    void addNhgAttr(NhgMsg& req, int type, const void *data, size_t alen)
    {
        size_t len = RTA_LENGTH(alen);
        struct rtattr *rta =
            (struct rtattr *)(((char *)&req.n) + NLMSG_ALIGN(req.n.nlmsg_len));
        rta->rta_type = (unsigned short)type;
        rta->rta_len = (unsigned short)len;
        if (alen)
        {
            memcpy(RTA_DATA(rta), data, alen);
        }
        req.n.nlmsg_len = (uint32_t)(NLMSG_ALIGN(req.n.nlmsg_len) + RTA_ALIGN(len));
    }

    void addNhgGateway(NhgMsg& req, const char *ip)
    {
        struct in_addr addr;
        inet_pton(AF_INET, ip, &addr);
        req.nhm.nh_family = AF_INET;
        addNhgAttr(req, NHA_GATEWAY, &addr, sizeof(addr));
    }

    void addNhgMembers(NhgMsg& req, const std::vector<uint32_t>& ids)
    {
        std::vector<struct nexthop_grp> grp(ids.size());
        for (size_t i = 0; i < ids.size(); i++)
        {
            memset(&grp[i], 0, sizeof(grp[i]));
            grp[i].id = ids[i];
        }
        addNhgAttr(req, NHA_GROUP, grp.data(), grp.size() * sizeof(struct nexthop_grp));
    }

    bool feedNhg(NhgMsg& req)
    {
        int len = (int)(req.n.nlmsg_len - NLMSG_LENGTH(sizeof(struct nhmsg)));
        return m_macSync->onFdbNhgMsg(&req.n, len);
    }

    bool getL2Nhg(uint32_t id, std::vector<FieldValueTuple>& values)
    {
        Table table(m_appDb.get(), APP_L2_NEXTHOP_GROUP_TABLE_NAME);
        return table.get(std::to_string(id), values);
    }

protected:
    std::shared_ptr<DBConnector> m_appDb;
    std::shared_ptr<DBConnector> m_stateDb;
    std::shared_ptr<DBConnector> m_cfgDb;
    std::shared_ptr<RedisPipeline> m_pipeline;
    std::unique_ptr<MacSync> m_macSync;
    std::unique_ptr<RouteSync> m_routeSync;
};

/*
 * zebra encodes the VNI as NDA_SRC_VNI. Reading NDA_VNI instead yields a
 * well-formed entry carrying vni 0.
 */
TEST_F(MacSyncTest, RemoteMacTakesVniFromSrcVni)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "vni"), std::to_string(TEST_VNI));
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "10.1.1.1");
}

/*
 * A withdrawal can arrive as an add carrying NUD_INCOMPLETE or NUD_FAILED,
 * which must remove the entry rather than install it.
 */
TEST_F(MacSyncTest, RemoteMacWithdrawnOnIncompleteState)
{
    MacMsg add;
    buildMacMsg(add, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(add, TEST_VLAN);
    addVtep(add, "10.1.1.1");
    addSrcVni(add, TEST_VNI);
    feed(add);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));

    MacMsg withdraw;
    buildMacMsg(withdraw, RTM_NEWNEIGH, NUD_INCOMPLETE);
    addVlan(withdraw, TEST_VLAN);
    addVtep(withdraw, "10.1.1.1");
    feed(withdraw);

    values.clear();
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

TEST_F(MacSyncTest, RemoteMacWithdrawnOnFailedState)
{
    MacMsg add;
    buildMacMsg(add, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(add, TEST_VLAN);
    addVtep(add, "10.1.1.1");
    addSrcVni(add, TEST_VNI);
    feed(add);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));

    MacMsg withdraw;
    buildMacMsg(withdraw, RTM_NEWNEIGH, NUD_FAILED);
    addVlan(withdraw, TEST_VLAN);
    addVtep(withdraw, "10.1.1.1");
    feed(withdraw);

    values.clear();
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

TEST_F(MacSyncTest, RemoteMacDeletedOnDelNeigh)
{
    MacMsg add;
    buildMacMsg(add, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(add, TEST_VLAN);
    addVtep(add, "10.1.1.1");
    addSrcVni(add, TEST_VNI);
    feed(add);

    MacMsg del;
    buildMacMsg(del, RTM_DELNEIGH, NUD_REACHABLE);
    addVlan(del, TEST_VLAN);
    addVtep(del, "10.1.1.1");
    feed(del);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/*
 * zebra replays router MACs on reconnect but never remote EVPN MACs, so an entry
 * left in APPL_DB by fdbsyncd before a mode change, or by a previous fpmsyncd,
 * must still be removable when zebra withdraws it.
 */
TEST_F(MacSyncTest, InheritedRemoteMacIsWithdrawn)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{
        {"remote_vtep", "10.1.1.1"},
        {"type", "dynamic"},
        {"vni", std::to_string(TEST_VNI)},
    });

    startInFpmMode();

    MacMsg del;
    buildMacMsg(del, RTM_DELNEIGH, NUD_REACHABLE);
    addVlan(del, TEST_VLAN);
    addVtep(del, "10.1.1.1");
    feed(del);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

TEST_F(MacSyncTest, StartingInFpmModeAdoptsExistingRemoteMacs)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"}});

    MacSync kernel(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    EXPECT_EQ(kernel.m_remoteMacs.count(TEST_KEY), 0u);

    startInFpmMode();
    EXPECT_EQ(m_macSync->m_remoteMacs.count(TEST_KEY), 1u);
}

/*
 * An adopted entry that zebra does not replay was withdrawn while we were down.
 * zebra will never mention it again, so end of replay is the only chance to
 * remove it.
 */
TEST_F(MacSyncTest, StaleRemoteMacSweptAtEndOfReplay)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"}});

    startInFpmMode();
    ASSERT_EQ(m_macSync->m_remoteMacs.count(TEST_KEY), 1u);

    m_macSync->m_remoteMacsSeen.clear();
    m_macSync->m_remoteReplayPending = true;
    m_macSync->onRemoteReplayEnd();

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
    EXPECT_EQ(m_macSync->m_remoteMacs.count(TEST_KEY), 0u);
}

/*
 * The marker is the whole answer, so a MAC zebra did not replay is gone the
 * moment it arrives. If zebra advertises it afterwards the entry comes back,
 * but it was absent in between: there is no hold-down to sit in.
 */
TEST_F(MacSyncTest, ReadvertisementAfterTheSweepRestoresTheMac)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"}});

    startInFpmMode();

    m_macSync->m_remoteMacsSeen.clear();
    m_macSync->m_remoteReplayPending = true;
    m_macSync->onRemoteReplayEnd();

    std::vector<FieldValueTuple> swept;
    ASSERT_FALSE(getEntry(TEST_KEY, swept));

    /* zebra catches up after the marker. */
    MacMsg late;
    buildMacMsg(late, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(late, TEST_VLAN);
    addVtep(late, "10.1.1.1");
    addSrcVni(late, TEST_VNI);
    feed(late);

    std::vector<FieldValueTuple> values;
    EXPECT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(m_macSync->m_remoteMacs.count(TEST_KEY), 1u);
}

TEST_F(MacSyncTest, ReplayedRemoteMacSurvivesTheSweep)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"}});

    startInFpmMode();

    m_macSync->m_remoteMacsSeen.clear();
    m_macSync->m_remoteReplayPending = true;

    MacMsg replay;
    buildMacMsg(replay, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(replay, TEST_VLAN);
    addVtep(replay, "10.1.1.1");
    addSrcVni(replay, TEST_VNI);
    feed(replay);

    m_macSync->onRemoteReplayEnd();

    std::vector<FieldValueTuple> values;
    EXPECT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(m_macSync->m_remoteMacs.count(TEST_KEY), 1u);
}

/* A marker outside a replay would otherwise delete every remote MAC. */
TEST_F(MacSyncTest, UnsolicitedReplayEndSweepsNothing)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"}});

    startInFpmMode();

    m_macSync->m_remoteReplayPending = false;
    m_macSync->onRemoteReplayEnd();

    std::vector<FieldValueTuple> values;
    EXPECT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(m_macSync->m_remoteMacs.count(TEST_KEY), 1u);
}

/* NUD_NOARP marks a sticky MAC, which fdbOrch consumes as a static entry. */
TEST_F(MacSyncTest, StickyRemoteMacIsStatic)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE | NUD_NOARP);
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "type"), "static");
}

TEST_F(MacSyncTest, NonStickyRemoteMacIsDynamic)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "type"), "dynamic");
}

/* Without NDA_VLAN the table key cannot be built, so nothing may be written. */
TEST_F(MacSyncTest, RemoteMacWithoutVlanIsRejected)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

TEST_F(MacSyncTest, RemoteMacWithoutVtepIsRejected)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/*
 * A truncated attribute drops the whole message: reading a four byte VNI out of
 * a one byte payload reads past the attribute and yields a plausible entry
 * under the wrong key or VNI.
 */
TEST_F(MacSyncTest, RemoteMacWithTruncatedAttributeIsDropped)
{
    const uint8_t oneByte = 1;

    const int truncatedAttrs[] = {NDA_VLAN, NDA_NH_ID, NDA_SRC_VNI, NDA_VNI};

    for (int truncated : truncatedAttrs)
    {
        MacMsg req;
        buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
        if (truncated != NDA_VLAN)
        {
            addVlan(req, TEST_VLAN);
        }
        addVtep(req, "10.1.1.1");
        if (truncated != NDA_SRC_VNI)
        {
            addSrcVni(req, TEST_VNI);
        }
        addAttr(req, truncated, &oneByte, sizeof(oneByte));
        feed(req);

        std::vector<std::string> keys;
        Table(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME).getKeys(keys);
        EXPECT_TRUE(keys.empty()) << "truncated attribute " << truncated;
    }

    MacMsg intact;
    buildMacMsg(intact, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(intact, TEST_VLAN);
    addVtep(intact, "10.1.1.1");
    addSrcVni(intact, TEST_VNI);
    feed(intact);

    std::vector<FieldValueTuple> values;
    EXPECT_TRUE(getEntry(TEST_KEY, values));
}

TEST_F(MacSyncTest, RemoteMacWithShortLladdrIsDropped)
{
    MacMsg req;
    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.n.nlmsg_type = RTM_NEWNEIGH;
    req.ndm.ndm_family = AF_BRIDGE;
    req.ndm.ndm_state = NUD_REACHABLE;
    addAttr(req, NDA_LLADDR, TEST_MAC, 4);
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<std::string> keys;
    Table(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME).getKeys(keys);
    EXPECT_TRUE(keys.empty());
}

/* In kernel mode fdbsyncd owns the table and MacSync must not touch it. */
TEST_F(MacSyncTest, KernelModeIgnoresRemoteMac)
{
    m_macSync->m_fpmMode = false;

    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/* IP neighbours share the message type and must not reach the MAC path. */
TEST_F(MacSyncTest, NonBridgeFamilyIsIgnored)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    req.ndm.ndm_family = AF_INET;
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/*
 * onMsgRaw filters on an allow-list of message types before dispatching. A
 * handler that works when called directly is still dead if its message type
 * is missing from that list, so these two drive the real path end to end.
 */
TEST_F(MacSyncTest, RemoteMacReachesMacSyncThroughOnMsgRaw)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    feedRaw(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "10.1.1.1");
    EXPECT_EQ(fieldValue(values, "vni"), std::to_string(TEST_VNI));
}

TEST_F(MacSyncTest, RemoteMacWithdrawalReachesMacSyncThroughOnMsgRaw)
{
    MacMsg add;
    buildMacMsg(add, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(add, TEST_VLAN);
    addVtep(add, "10.1.1.1");
    addSrcVni(add, TEST_VNI);
    feedRaw(add);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));

    MacMsg del;
    buildMacMsg(del, RTM_DELNEIGH, NUD_REACHABLE);
    addVlan(del, TEST_VLAN);
    feedRaw(del);

    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/* Captures what MacSync sends so the replay sequence can be inspected. */
class RecordingFpm : public FpmInterface
{
public:
    bool send(nlmsghdr *hdr) override
    {
        size_t len = hdr->nlmsg_len ? hdr->nlmsg_len : NLMSG_LENGTH(0);
        std::vector<uint8_t> copy(len);
        memcpy(copy.data(), hdr, len);
        m_sent.push_back(std::move(copy));
        return true;
    }

    int getFd() override { return -1; }
    uint64_t readData() override { return 0; }

    size_t count() const { return m_sent.size(); }

    const nlmsghdr *at(size_t i) const
    {
        return static_cast<const nlmsghdr *>(static_cast<const void *>(m_sent.at(i).data()));
    }

private:
    std::vector<std::vector<uint8_t>> m_sent;
};

/*
 * The outbound encoding zebra actually parses. Stickiness rides in ndm_flags as
 * NTF_STICKY, and zebra sets NUD_NOARP only alongside it, so a hardware-learnt
 * MAC must carry neither: were it sent sticky, BGP would advertise it as an
 * EVPN static MAC and the address could never move. No NDA_PROTOCOL is sent:
 * zebra reads the protocol only to drop echoes of its own entries.
 */
static const struct rtattr *findAttr(const nlmsghdr *hdr, int type)
{
    const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(hdr);
    int len = (int)(hdr->nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg)));
    const struct rtattr *rta =
        (const struct rtattr *)(const void *)((const char *)ndm + NLMSG_ALIGN(sizeof(struct ndmsg)));

    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len))
    {
        if (rta->rta_type == type)
            return rta;
    }
    return nullptr;
}

TEST_F(MacSyncTest, LocalDynamicMacIsNotSticky)
{
    seedStateFdb("Vlan100:00:11:22:33:44:55", "lo", false);

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 2u);

    const nlmsghdr *hdr = fpm.at(0);
    const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(hdr);

    EXPECT_TRUE(ndm->ndm_flags & NTF_MASTER);
    EXPECT_TRUE(ndm->ndm_flags & NTF_EXT_LEARNED);
    EXPECT_FALSE(ndm->ndm_flags & NTF_STICKY);
    EXPECT_FALSE(ndm->ndm_state & NUD_NOARP);

    EXPECT_EQ(findAttr(hdr, NDA_PROTOCOL), nullptr);
}

/*
 * A provisioned MAC is pinned to a port by configuration, so it is advertised
 * sticky and remote PEs reject a move for it (RFC 7432 section 15.2). Only local
 * entries reach STATE_DB, so this can never catch an EVPN-learnt address.
 */
TEST_F(MacSyncTest, LocalStaticMacIsSticky)
{
    seedStateFdb("Vlan100:00:11:22:33:44:66", "lo", true);

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 2u);

    const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(fpm.at(0));

    EXPECT_TRUE(ndm->ndm_flags & NTF_STICKY);
    EXPECT_TRUE(ndm->ndm_state & NUD_NOARP);
}

/*
 * A port can be torn down before orchagent removes its FDB entries from
 * STATE_DB, so the port name no longer resolves when the delete arrives. The
 * delete must still reach zebra, against the ifindex the MAC was added on.
 */
TEST_F(MacSyncTest, LocalMacDeleteReachesZebraAfterThePortIsGone)
{
    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 1u);

    KeyOpFieldsValuesTuple add{TEST_KEY, SET_COMMAND, {{"port", "Ethernet0"}, {"type", "dynamic"}}};
    m_macSync->m_ifNameToIndex = [](const std::string&) { return 77u; };
    m_macSync->processStateFdbEntry(add);
    ASSERT_EQ(fpm.count(), 2u);
    EXPECT_EQ(fpm.at(1)->nlmsg_type, RTM_NEWNEIGH);

    m_macSync->m_ifNameToIndex = [](const std::string&) { return 0u; };
    KeyOpFieldsValuesTuple del{TEST_KEY, DEL_COMMAND, {}};
    m_macSync->processStateFdbEntry(del);

    ASSERT_EQ(fpm.count(), 3u);
    EXPECT_EQ(fpm.at(2)->nlmsg_type, RTM_DELNEIGH);
    const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(fpm.at(2));
    EXPECT_EQ(ndm->ndm_ifindex, 77);
    EXPECT_EQ(m_macSync->m_localMacs.count(TEST_KEY), 0u);
}

/*
 * orchagent can also refresh the entry once the port is gone. The refresh cannot be
 * sent, so zebra still holds the MAC on the ifindex it last heard, whichever port
 * the refresh names, and the delete must go there, even once that port resolves.
 */
TEST_F(MacSyncTest, LocalMacRefreshAfterThePortIsGoneKeepsItsIfindex)
{
    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 1u);

    KeyOpFieldsValuesTuple add{TEST_KEY, SET_COMMAND, {{"port", "Ethernet0"}, {"type", "dynamic"}}};
    m_macSync->m_ifNameToIndex = [](const std::string&) { return 77u; };
    m_macSync->processStateFdbEntry(add);
    ASSERT_EQ(fpm.count(), 2u);

    m_macSync->m_ifNameToIndex = [](const std::string&) { return 0u; };
    m_macSync->processStateFdbEntry(add);
    KeyOpFieldsValuesTuple moved{TEST_KEY, SET_COMMAND, {{"port", "Ethernet4"}, {"type", "dynamic"}}};
    m_macSync->processStateFdbEntry(moved);
    EXPECT_EQ(fpm.count(), 2u);

    m_macSync->m_ifNameToIndex = [](const std::string& port) { return port == "Ethernet4" ? 88u : 0u; };
    KeyOpFieldsValuesTuple del{TEST_KEY, DEL_COMMAND, {}};
    m_macSync->processStateFdbEntry(del);

    ASSERT_EQ(fpm.count(), 3u);
    EXPECT_EQ(fpm.at(2)->nlmsg_type, RTM_DELNEIGH);
    const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(fpm.at(2));
    EXPECT_EQ(ndm->ndm_ifindex, 77);
}

/* A MAC whose port never resolved was never sent, so there is nothing to withdraw. */
TEST_F(MacSyncTest, LocalMacOnAnUnresolvedPortSendsNothing)
{
    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 1u);

    m_macSync->m_ifNameToIndex = [](const std::string&) { return 0u; };
    KeyOpFieldsValuesTuple add{TEST_KEY, SET_COMMAND, {{"port", "Ethernet0"}, {"type", "dynamic"}}};
    m_macSync->processStateFdbEntry(add);
    KeyOpFieldsValuesTuple del{TEST_KEY, DEL_COMMAND, {}};
    m_macSync->processStateFdbEntry(del);

    EXPECT_EQ(fpm.count(), 1u);
}

/*
 * The replay must come from STATE_DB, not from whatever the subscriber happens
 * to have delivered: zebra can connect before the select loop has run, and a
 * replay of nothing tells zebra to withdraw every local MAC.
 */
/*
 * A MAC on an Ethernet Segment we also hold locally is reachable through our own
 * access port, so zebra sends it against that port with neither a VTEP nor a
 * nexthop group. It must be programmed against the port, not discarded as the
 * bridge-side duplicate, and FdbOrch disables ageing on it.
 */
TEST_F(MacSyncTest, MacOnLocalEthernetSegmentProgrammedAgainstItsPort)
{
    Table cfgEs(m_cfgDb.get(), "EVPN_ETHERNET_SEGMENT");
    cfgEs.set("lo", std::vector<FieldValueTuple>{{"esi", "AUTO"}});

    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE | NUD_NOARP);
    req.ndm.ndm_ifindex = (int)if_nametoindex("lo");
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "ifname"), "lo");
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "");
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "");
    EXPECT_EQ(fieldValue(values, "type"), "static");

    cfgEs.del("lo");
}

/* The same message on a port with no Ethernet Segment is the bridge-side copy of
 * a remote MAC, and is still discarded. */
TEST_F(MacSyncTest, MacOnNonEsPortWithoutVtepIsSkipped)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    req.ndm.ndm_ifindex = (int)if_nametoindex("lo");
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/*
 * zebra sizes NDA_DST from the address family it guessed rather than from what
 * it actually holds, so a MAC with no VTEP still arrives carrying a 16 byte
 * all-zero destination. Treating that as a real address published `::` as the
 * remote VTEP and hid the Ethernet Segment the MAC really sits on.
 */
TEST_F(MacSyncTest, UnspecifiedVtepIsNotAnAddress)
{
    Table cfgEs(m_cfgDb.get(), "EVPN_ETHERNET_SEGMENT");
    cfgEs.set("lo", std::vector<FieldValueTuple>{{"esi", "AUTO"}});

    struct in6_addr unspecified;
    memset(&unspecified, 0, sizeof(unspecified));

    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE | NUD_NOARP);
    req.ndm.ndm_ifindex = (int)if_nametoindex("lo");
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    addAttr(req, NDA_DST, &unspecified, sizeof(unspecified));
    feed(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "ifname"), "lo");
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "");

    cfgEs.del("lo");
}

/* Same encoding on a port that is not an Ethernet Segment: there is nothing to
 * program the MAC against, so it must be dropped rather than published. */
TEST_F(MacSyncTest, UnspecifiedVtepOnNonEsPortIsSkipped)
{
    struct in6_addr unspecified;
    memset(&unspecified, 0, sizeof(unspecified));

    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    req.ndm.ndm_ifindex = (int)if_nametoindex("lo");
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    addAttr(req, NDA_DST, &unspecified, sizeof(unspecified));
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/*
 * A VTEP is 4 or 16 bytes. A destination of any other size is malformed, not "no
 * VTEP": on an Ethernet Segment port it would replace the MAC's row with that port,
 * so the message is dropped and the row left as it was.
 */
TEST_F(MacSyncTest, RemoteMacWithMalformedVtepIsDropped)
{
    Table cfgEs(m_cfgDb.get(), "EVPN_ETHERNET_SEGMENT");
    cfgEs.set("lo", std::vector<FieldValueTuple>{{"esi", "AUTO"}});

    MacMsg add;
    buildMacMsg(add, RTM_NEWNEIGH, NUD_REACHABLE);
    add.ndm.ndm_ifindex = (int)if_nametoindex("lo");
    addVlan(add, TEST_VLAN);
    addSrcVni(add, TEST_VNI);
    addVtep(add, "10.1.1.1");
    feed(add);

    const uint8_t partial[5] = {10, 2, 2, 2, 2};
    const size_t lengths[] = {2, 5};
    for (size_t len : lengths)
    {
        MacMsg req;
        buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE | NUD_NOARP);
        req.ndm.ndm_ifindex = (int)if_nametoindex("lo");
        addVlan(req, TEST_VLAN);
        addSrcVni(req, TEST_VNI);
        addAttr(req, NDA_DST, partial, len);
        feed(req);
    }

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "10.1.1.1");
    EXPECT_EQ(fieldValue(values, "ifname"), "");
    EXPECT_EQ(fieldValue(values, "type"), "dynamic");

    cfgEs.del("lo");
}

/*
 * A MAC behind an Ethernet Segment reaches several VTEPs at once, so zebra
 * resolves it to an L2 nexthop group and sends NDA_NH_ID with no NDA_DST. It
 * has to be programmed against that group rather than discarded as though it
 * were the harmless bridge-side duplicate. The group itself is published to
 * L2_NEXTHOP_GROUP_TABLE separately, by onFdbNhgMsg() in fpm mode.
 */
TEST_F(MacSyncTest, EsBackedRemoteMacProgrammedAgainstNexthopGroup)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    addNhgId(req, 4242);
    feed(req);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4242");
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "");
    EXPECT_EQ(fieldValue(values, "vni"), std::to_string(TEST_VNI));
}

/* Zero is the "no group" sentinel, so such a MAC still needs a VTEP and is the
 * bridge-side copy when it has none. */
TEST_F(MacSyncTest, RemoteMacWithZeroNexthopGroupIsNotProgrammed)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    addNhgId(req, 0);
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/* An ES-backed MAC is withdrawn the same way as a VTEP-backed one. */
TEST_F(MacSyncTest, EsBackedRemoteMacWithdrawn)
{
    MacMsg add;
    buildMacMsg(add, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(add, TEST_VLAN);
    addSrcVni(add, TEST_VNI);
    addNhgId(add, 4242);
    feed(add);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));

    MacMsg del;
    buildMacMsg(del, RTM_DELNEIGH, NUD_REACHABLE);
    addVlan(del, TEST_VLAN);
    addNhgId(del, 4242);
    feed(del);

    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/*
 * fpm mode used to be refused outright while Ethernet Segments existed, because
 * an ES-backed MAC was dropped for want of a VTEP. Now that such a MAC is
 * carried as a nexthop group the two features coexist, so the mode must be
 * accepted and the MAC still programmed.
 */
TEST_F(MacSyncTest, FpmModeCoexistsWithEvpnMultihoming)
{
    Table cfgEs(m_cfgDb.get(), "EVPN_ETHERNET_SEGMENT");
    cfgEs.set("PortChannel121", std::vector<FieldValueTuple>{{"esi", "AUTO"}});
    Table fdbSync(m_cfgDb.get(), CFG_FDB_SYNC_TABLE_NAME);
    fdbSync.set("global", std::vector<FieldValueTuple>{{"mac_sync_mode", "fpm"}});

    MacSync macSync(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    EXPECT_TRUE(macSync.isFpmMode());

    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(req, TEST_VLAN);
    addSrcVni(req, TEST_VNI);
    addNhgId(req, 4242);
    feed(req, &macSync);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4242");

    cfgEs.del("PortChannel121");
}

TEST_F(MacSyncTest, L3EvpnMhRunsFpmModeWhateverFdbSyncSays)
{
    Table fdbSync(m_cfgDb.get(), CFG_FDB_SYNC_TABLE_NAME);
    fdbSync.set("global", std::vector<FieldValueTuple>{{"mac_sync_mode", "kernel"}});

    MacSync plain(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    EXPECT_FALSE(plain.isFpmMode());

    Table deviceMetadata(m_cfgDb.get(), CFG_DEVICE_METADATA_TABLE_NAME);
    deviceMetadata.set("localhost", std::vector<FieldValueTuple>{{"subtype", "L3EvpnMH"}});

    MacSync l3EvpnMh(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    EXPECT_TRUE(l3EvpnMh.isFpmMode());

    /* fdbsyncd follows the mode fpmsyncd runs, not the one configured. */
    std::string published;
    ASSERT_TRUE(Table(m_stateDb.get(), STATE_FDB_SYNC_TABLE_NAME).hget("global", "mac_sync_mode", published));
    EXPECT_EQ(published, "fpm");
}

/*
 * The mode is read once, at startup, as zebra reads --kernel-mac-ext-learn, so a
 * change to FDB_SYNC applies on the next bgp restart and never splits the two ends
 * of the FPM channel. It is published for fdbsyncd, which runs in the swss container
 * and so is not restarted with bgp.
 */
TEST_F(MacSyncTest, MacSyncModeIsReadAtStartupAndPublished)
{
    Table stateFdbSync(m_stateDb.get(), STATE_FDB_SYNC_TABLE_NAME);
    std::string published;

    MacSync unset(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    EXPECT_FALSE(unset.isFpmMode());
    ASSERT_TRUE(stateFdbSync.hget("global", "mac_sync_mode", published));
    EXPECT_EQ(published, "kernel");

    Table fdbSync(m_cfgDb.get(), CFG_FDB_SYNC_TABLE_NAME);
    fdbSync.set("global", std::vector<FieldValueTuple>{{"mac_sync_mode", "fpm"}});

    MacSync fpm(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    EXPECT_TRUE(fpm.isFpmMode());
    EXPECT_FALSE(unset.isFpmMode());
    ASSERT_TRUE(stateFdbSync.hget("global", "mac_sync_mode", published));
    EXPECT_EQ(published, "fpm");
}

TEST_F(MacSyncTest, ReplayLoadsLocalMacsFromStateDb)
{
    /* Deliberately not touching m_localMacs - only STATE_DB. "lo" is used
     * because sendLocalMac resolves the port via if_nametoindex. */
    seedStateFdb("Vlan100:00:11:22:33:44:55", "lo", false);

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);

    ASSERT_EQ(fpm.count(), 2u);
    EXPECT_EQ(fpm.at(0)->nlmsg_type, RTM_NEWNEIGH);
    EXPECT_EQ(fpm.at(1)->nlmsg_type, RTM_FPM_MAC_REPLAY_END);

    /* Both must carry the same generation or the marker sweeps what it replayed. */
    EXPECT_EQ(fpm.at(0)->nlmsg_seq, fpm.at(1)->nlmsg_seq);
    EXPECT_NE(fpm.at(0)->nlmsg_seq, 0u);
}

/*
 * A connection made while fdbsyncd owns MACs starts no session: nothing is
 * replayed, no generation is consumed and no remote replay is expected.
 */
TEST_F(MacSyncTest, KernelModeConnectStartsNoSession)
{
    Table stateFdbSync(m_stateDb.get(), STATE_FDB_SYNC_TABLE_NAME);
    stateFdbSync.hset("global", "generation", "41");
    seedStateFdb("Vlan100:00:11:22:33:44:66", "lo", false);

    m_macSync->m_fpmMode = false;
    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);

    EXPECT_EQ(fpm.count(), 0u);
    EXPECT_FALSE(m_macSync->m_remoteReplayPending);
    std::string generation;
    ASSERT_TRUE(stateFdbSync.hget("global", "generation", generation));
    EXPECT_EQ(generation, "41");
}

/*
 * A generation that repeats across an fpmsyncd restart leaves previously
 * stamped MACs looking current, so the sweep never removes anything.
 */
TEST_F(MacSyncTest, GenerationAdvancesOnEveryConnect)
{
    seedStateFdb("Vlan100:00:11:22:33:44:55", "lo", false);

    RecordingFpm first;
    m_macSync->onFpmConnected(first);
    ASSERT_EQ(first.count(), 2u);
    uint32_t g1 = first.at(1)->nlmsg_seq;

    m_macSync->onFpmDisconnected();

    RecordingFpm second;
    m_macSync->onFpmConnected(second);
    ASSERT_EQ(second.count(), 2u);
    uint32_t g2 = second.at(1)->nlmsg_seq;

    EXPECT_GT(g2, g1);
    EXPECT_EQ(second.at(0)->nlmsg_seq, g2);
}

/*
 * A restarted fpmsyncd must not reissue a generation zebra has already seen,
 * or the MACs stamped by the previous process look current and are never swept.
 * A second instance stands in for the restarted process: its members start from
 * their initializers, so only what reached STATE_DB carries over.
 */
TEST_F(MacSyncTest, GenerationDoesNotRepeatAcrossRestart)
{
    seedStateFdb("Vlan100:00:11:22:33:44:55", "lo", false);

    RecordingFpm first;
    m_macSync->onFpmConnected(first);
    ASSERT_EQ(first.count(), 2u);
    uint32_t before = first.at(1)->nlmsg_seq;

    MacSync restarted(m_pipeline.get(), m_stateDb.get(), m_cfgDb.get());
    restarted.m_fpmMode = true;

    RecordingFpm second;
    restarted.onFpmConnected(second);
    ASSERT_EQ(second.count(), 2u);

    EXPECT_NE(second.at(1)->nlmsg_seq, before);
    EXPECT_EQ(second.at(0)->nlmsg_seq, second.at(1)->nlmsg_seq);
}

/* The marker must still close a replay that carried no MACs. */
TEST_F(MacSyncTest, ReplayWithNoLocalMacsStillSendsMarker)
{
    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);

    ASSERT_EQ(fpm.count(), 1u);
    EXPECT_EQ(fpm.at(0)->nlmsg_type, RTM_FPM_MAC_REPLAY_END);
    EXPECT_NE(fpm.at(0)->nlmsg_seq, 0u);
}

/*
 * The marker makes zebra drop every local MAC it did not just receive, so it
 * asserts that STATE_DB holds the real set. Sending it before orchagent has
 * signalled PortInitDone turns "orchagent has not filled STATE_DB yet" into
 * "SONiC has no MACs", withdrawing MACs that exist.
 */
TEST_F(MacSyncTest, MarkerIsHeldUntilOrchagentIsReady)
{
    clearPortInitDone();
    seedStateFdb("Vlan100:00:11:22:33:44:55", "lo", false);

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);

    /* The MAC still goes out; only the marker waits. */
    ASSERT_EQ(fpm.count(), 1u);
    EXPECT_EQ(fpm.at(0)->nlmsg_type, RTM_NEWNEIGH);
    EXPECT_TRUE(m_macSync->m_replayEndPending);
}

/* Once orchagent publishes, its silence means "no MACs" and the marker is due. */
TEST_F(MacSyncTest, HeldMarkerIsSentOnceOrchagentPublishes)
{
    clearPortInitDone();

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 0u);
    ASSERT_TRUE(m_macSync->m_replayEndPending);

    setPortInitDone();
    m_macSync->processStateFdb();

    ASSERT_EQ(fpm.count(), 1u);
    EXPECT_EQ(fpm.at(0)->nlmsg_type, RTM_FPM_MAC_REPLAY_END);
    EXPECT_FALSE(m_macSync->m_replayEndPending);
}

/* A held marker must not go out while orchagent is still unready. */
TEST_F(MacSyncTest, HeldMarkerSurvivesAnEarlyRetry)
{
    clearPortInitDone();

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_TRUE(m_macSync->m_replayEndPending);

    m_macSync->processStateFdb();

    EXPECT_EQ(fpm.count(), 0u);
    EXPECT_TRUE(m_macSync->m_replayEndPending);
}

/*
 * PortInitDone is the only wake-up a held marker gets when orchagent comes up
 * owning no MACs: it publishes nothing to STATE_DB, so waiting on FDB traffic
 * alone would hold the marker until the next FPM reconnect.
 */
TEST_F(MacSyncTest, HeldMarkerIsSentWhenPortInitDoneArrives)
{
    clearPortInitDone();

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_EQ(fpm.count(), 0u);
    ASSERT_TRUE(m_macSync->m_replayEndPending);

    setPortInitDone();
    m_macSync->processAppPort();

    ASSERT_EQ(fpm.count(), 1u);
    EXPECT_EQ(fpm.at(0)->nlmsg_type, RTM_FPM_MAC_REPLAY_END);
    EXPECT_FALSE(m_macSync->m_replayEndPending);
}

/* The same wake-up must not release the marker while orchagent is still absent. */
TEST_F(MacSyncTest, PortTableActivityAloneDoesNotReleaseTheMarker)
{
    clearPortInitDone();

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_TRUE(m_macSync->m_replayEndPending);

    m_macSync->processAppPort();

    EXPECT_EQ(fpm.count(), 0u);
    EXPECT_TRUE(m_macSync->m_replayEndPending);
}

/* A marker owed to a session that has gone away must not follow the next one. */
TEST_F(MacSyncTest, HeldMarkerIsDroppedOnDisconnect)
{
    clearPortInitDone();

    RecordingFpm fpm;
    m_macSync->onFpmConnected(fpm);
    ASSERT_TRUE(m_macSync->m_replayEndPending);

    m_macSync->onFpmDisconnected();
    EXPECT_FALSE(m_macSync->m_replayEndPending);
}

/*
 * The FDB nexthop cases below all share one hazard: RTM_NEWNEXTHOP is also how
 * L3 nexthop groups arrive, and routesync will publish anything it is handed as
 * a real NEXTHOP_GROUP. Misclassifying in either direction is silent.
 */
TEST_F(MacSyncTest, FdbNexthopWithGatewayPublishesRemoteVtep)
{
    NhgMsg req;
    buildNhgMsg(req, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(req, "10.1.1.1");
    ASSERT_TRUE(feedNhg(req));

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getL2Nhg(4001, values));
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "10.1.1.1");
}

TEST_F(MacSyncTest, FdbNexthopGroupPublishesItsMembers)
{
    NhgMsg a, b, g;
    buildNhgMsg(a, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(a, "10.1.1.1");
    feedNhg(a);

    buildNhgMsg(b, RTM_NEWNEXTHOP, 4002);
    addNhgGateway(b, "10.1.1.2");
    feedNhg(b);

    buildNhgMsg(g, RTM_NEWNEXTHOP, 5000);
    addNhgMembers(g, {4001, 4002});
    ASSERT_TRUE(feedNhg(g));

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getL2Nhg(5000, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4001,4002");
}

/* fdbOrch would resolve the group against a nexthop that does not exist. */
TEST_F(MacSyncTest, FdbNexthopGroupWithUnknownMemberIsNotPublished)
{
    NhgMsg g;
    buildNhgMsg(g, RTM_NEWNEXTHOP, 5000);
    addNhgMembers(g, {4001, 9999});
    EXPECT_TRUE(feedNhg(g));

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getL2Nhg(5000, values));
}

/* Withdrawing a member must re-derive every group that named it. */
TEST_F(MacSyncTest, FdbNexthopDeleteRederivesTheGroupsThatNamedIt)
{
    NhgMsg a, b, g, del;
    buildNhgMsg(a, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(a, "10.1.1.1");
    feedNhg(a);
    buildNhgMsg(b, RTM_NEWNEXTHOP, 4002);
    addNhgGateway(b, "10.1.1.2");
    feedNhg(b);
    buildNhgMsg(g, RTM_NEWNEXTHOP, 5000);
    addNhgMembers(g, {4001, 4002});
    feedNhg(g);

    buildNhgMsg(del, RTM_DELNEXTHOP, 4001);
    ASSERT_TRUE(feedNhg(del));

    std::vector<FieldValueTuple> gone;
    EXPECT_FALSE(getL2Nhg(4001, gone));

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getL2Nhg(5000, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4002");
}

/*
 * A replay can deliver a group before its members. It must be held and
 * published once the last member arrives, not dropped for good.
 */
TEST_F(MacSyncTest, FdbNexthopGroupBeforeItsMembersIsPublishedWhenTheyArrive)
{
    NhgMsg g, a, b;
    buildNhgMsg(g, RTM_NEWNEXTHOP, 5000);
    addNhgMembers(g, {4001, 4002});
    EXPECT_TRUE(feedNhg(g));

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getL2Nhg(5000, values));

    buildNhgMsg(a, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(a, "10.1.1.1");
    feedNhg(a);
    EXPECT_FALSE(getL2Nhg(5000, values));

    buildNhgMsg(b, RTM_NEWNEXTHOP, 4002);
    addNhgGateway(b, "10.1.1.2");
    feedNhg(b);

    ASSERT_TRUE(getL2Nhg(5000, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4001,4002");
    EXPECT_TRUE(m_macSync->m_pendingL2NhgGroups.empty());
}

/*
 * A withdrawn member comes back and zebra resends the group, in either order.
 * Both orders must end with the full group published.
 */
TEST_F(MacSyncTest, FdbNexthopMemberDeleteAndReaddRestoresTheGroup)
{
    for (bool groupFirst : {false, true})
    {
        NhgMsg a, b, g, del, readd, regroup;
        buildNhgMsg(a, RTM_NEWNEXTHOP, 4001);
        addNhgGateway(a, "10.1.1.1");
        feedNhg(a);
        buildNhgMsg(b, RTM_NEWNEXTHOP, 4002);
        addNhgGateway(b, "10.1.1.2");
        feedNhg(b);
        buildNhgMsg(g, RTM_NEWNEXTHOP, 5000);
        addNhgMembers(g, {4001, 4002});
        feedNhg(g);

        buildNhgMsg(del, RTM_DELNEXTHOP, 4001);
        feedNhg(del);

        std::vector<FieldValueTuple> values;
        ASSERT_TRUE(getL2Nhg(5000, values));
        EXPECT_EQ(fieldValue(values, "nexthop_group"), "4002");

        buildNhgMsg(readd, RTM_NEWNEXTHOP, 4001);
        addNhgGateway(readd, "10.1.1.1");
        buildNhgMsg(regroup, RTM_NEWNEXTHOP, 5000);
        addNhgMembers(regroup, {4001, 4002});
        if (groupFirst)
        {
            feedNhg(regroup);
            feedNhg(readd);
        }
        else
        {
            feedNhg(readd);
            feedNhg(regroup);
        }

        ASSERT_TRUE(getL2Nhg(5000, values)) << "groupFirst " << groupFirst;
        EXPECT_EQ(fieldValue(values, "nexthop_group"), "4001,4002") << "groupFirst " << groupFirst;
    }
}

/* A group withdrawn while it is held must not be published by a late member. */
TEST_F(MacSyncTest, FdbNexthopHeldGroupDeletedBeforeItsMembersIsForgotten)
{
    NhgMsg g, del, a;
    buildNhgMsg(g, RTM_NEWNEXTHOP, 5000);
    addNhgMembers(g, {4001});
    feedNhg(g);
    buildNhgMsg(del, RTM_DELNEXTHOP, 5000);
    feedNhg(del);

    buildNhgMsg(a, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(a, "10.1.1.1");
    feedNhg(a);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getL2Nhg(5000, values));
}

/* A truncated attribute drops the nexthop instead of reading past it. */
TEST_F(MacSyncTest, FdbNexthopWithTruncatedAttributeIsDropped)
{
    const uint8_t shortPayload[3] = {10, 1, 1};

    NhgMsg shortId;
    memset(&shortId, 0, sizeof(shortId));
    shortId.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg));
    shortId.n.nlmsg_type = RTM_NEWNEXTHOP;
    shortId.nhm.nh_family = AF_INET;
    addNhgAttr(shortId, NHA_ID, shortPayload, 1);
    addNhgAttr(shortId, NHA_FDB, nullptr, 0);
    addNhgAttr(shortId, NHA_GATEWAY, shortPayload, 3);
    EXPECT_TRUE(feedNhg(shortId));

    NhgMsg shortGw;
    buildNhgMsg(shortGw, RTM_NEWNEXTHOP, 4001);
    shortGw.nhm.nh_family = AF_INET;
    addNhgAttr(shortGw, NHA_GATEWAY, shortPayload, 3);
    EXPECT_TRUE(feedNhg(shortGw));

    NhgMsg a, oddGroup;
    buildNhgMsg(a, RTM_NEWNEXTHOP, 4002);
    addNhgGateway(a, "10.1.1.2");
    feedNhg(a);
    buildNhgMsg(oddGroup, RTM_NEWNEXTHOP, 5000);
    struct nexthop_grp member;
    memset(&member, 0, sizeof(member));
    member.id = 4002;
    addNhgAttr(oddGroup, NHA_GROUP, &member, sizeof(member) - 1);
    EXPECT_TRUE(feedNhg(oddGroup));

    std::vector<std::string> keys;
    Table(m_appDb.get(), APP_L2_NEXTHOP_GROUP_TABLE_NAME).getKeys(keys);
    ASSERT_EQ(keys.size(), 1u);
    EXPECT_EQ(keys[0], "4002");
}

/* An output interface makes it an ordinary nexthop, not an ES destination. */
TEST_F(MacSyncTest, FdbNexthopWithOifIsNotPublished)
{
    NhgMsg req;
    uint32_t oif = 7;

    buildNhgMsg(req, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(req, "10.1.1.1");
    addNhgAttr(req, NHA_OIF, &oif, sizeof(oif));
    EXPECT_TRUE(feedNhg(req));

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getL2Nhg(4001, values));
}

/*
 * The safety property: without NHA_FDB the message is an L3 nexthop and must be
 * declined, or routesync never sees it and the route's group disappears.
 */
TEST_F(MacSyncTest, NonFdbNexthopIsDeclinedForTheRoutePath)
{
    NhgMsg req;
    buildNhgMsg(req, RTM_NEWNEXTHOP, 4001, false /* no NHA_FDB */);
    addNhgGateway(req, "10.1.1.1");

    EXPECT_FALSE(feedNhg(req));

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getL2Nhg(4001, values));
}

/* fdbsyncd still owns the table while the kernel is the transport. */
TEST_F(MacSyncTest, FdbNexthopIsConsumedButNotPublishedInKernelMode)
{
    m_macSync->m_fpmMode = false;

    NhgMsg req;
    buildNhgMsg(req, RTM_NEWNEXTHOP, 4001);
    addNhgGateway(req, "10.1.1.1");

    /* Consumed, so it cannot reach the route path, but not published. */
    EXPECT_TRUE(feedNhg(req));

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getL2Nhg(4001, values));
}


/*
 * set() merges fields, so a MAC that moves from a VTEP to a nexthop group must
 * not keep its remote_vtep: fdbOrch would pick one of the two destinations.
 */
TEST_F(MacSyncTest, RemoteMacDestinationChangeReplacesTheRow)
{
    MacMsg vtep;
    buildMacMsg(vtep, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(vtep, TEST_VLAN);
    addVtep(vtep, "10.1.1.1");
    addSrcVni(vtep, TEST_VNI);
    feed(vtep);

    MacMsg nhg;
    buildMacMsg(nhg, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(nhg, TEST_VLAN);
    addSrcVni(nhg, TEST_VNI);
    addNhgId(nhg, 4242);
    feed(nhg);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4242");
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "");
}

/*
 * A stream that ends in an incomplete attribute stops the parse there. The
 * attributes before it are well formed, so the message must be dropped rather
 * than programmed without the VNI that follows.
 */
TEST_F(MacSyncTest, RemoteMacWithMalformedTailIsDropped)
{
    MacMsg overrun;
    buildMacMsg(overrun, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(overrun, TEST_VLAN);
    addVtep(overrun, "10.1.1.1");
    struct rtattr *vni = nextAttr(overrun);
    addSrcVni(overrun, TEST_VNI);
    vni->rta_len = (unsigned short)RTA_LENGTH(2 * sizeof(uint32_t));
    feed(overrun);

    MacMsg partialHeader;
    buildMacMsg(partialHeader, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(partialHeader, TEST_VLAN);
    addVtep(partialHeader, "10.1.1.1");
    addSrcVni(partialHeader, TEST_VNI);
    partialHeader.n.nlmsg_len += 2;
    feed(partialHeader);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

/* The last attribute may come without its alignment padding, as the kernel allows. */
TEST_F(MacSyncTest, RemoteMacWithUnpaddedLastAttributeIsAccepted)
{
    MacMsg req;
    buildMacMsg(req, RTM_NEWNEIGH, NUD_REACHABLE);
    addVtep(req, "10.1.1.1");
    addSrcVni(req, TEST_VNI);
    addVlan(req, TEST_VLAN);
    req.n.nlmsg_len -= (uint32_t)(RTA_ALIGN(RTA_LENGTH(sizeof(uint16_t))) - RTA_LENGTH(sizeof(uint16_t)));
    feed(req);

    std::vector<FieldValueTuple> values;
    EXPECT_TRUE(getEntry(TEST_KEY, values));
}

/*
 * zebra withdraws and moves a MAC by key, whoever wrote its row: an earlier
 * fpmsyncd, or fdbsyncd in kernel mode, can leave one this instance never wrote.
 */
TEST_F(MacSyncTest, RemoteMacWithdrawalRemovesARowItDidNotWrite)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"},
                                                      {"type", "dynamic"},
                                                      {"vni", std::to_string(TEST_VNI)}});

    MacMsg del;
    buildMacMsg(del, RTM_DELNEIGH, NUD_REACHABLE);
    addVlan(del, TEST_VLAN);
    addVtep(del, "10.1.1.1");
    feed(del);

    std::vector<FieldValueTuple> values;
    EXPECT_FALSE(getEntry(TEST_KEY, values));
}

TEST_F(MacSyncTest, RemoteMacDestinationChangeReplacesARowItDidNotWrite)
{
    Table appFdb(m_appDb.get(), APP_VXLAN_FDB_TABLE_NAME);
    appFdb.set(TEST_KEY, std::vector<FieldValueTuple>{{"remote_vtep", "10.1.1.1"},
                                                      {"type", "dynamic"},
                                                      {"vni", std::to_string(TEST_VNI)}});

    MacMsg nhg;
    buildMacMsg(nhg, RTM_NEWNEIGH, NUD_REACHABLE);
    addVlan(nhg, TEST_VLAN);
    addSrcVni(nhg, TEST_VNI);
    addNhgId(nhg, 4242);
    feed(nhg);

    std::vector<FieldValueTuple> values;
    ASSERT_TRUE(getEntry(TEST_KEY, values));
    EXPECT_EQ(fieldValue(values, "nexthop_group"), "4242");
    EXPECT_EQ(fieldValue(values, "remote_vtep"), "");
}
