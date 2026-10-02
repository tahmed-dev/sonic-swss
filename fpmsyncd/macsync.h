#ifndef __MACSYNC__
#define __MACSYNC__

#include <linux/rtnetlink.h>
#include <linux/neighbour.h>
#include <linux/nexthop.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "dbconnector.h"
#include "producerstatetable.h"
#include "selectabletimer.h"
#include "subscriberstatetable.h"
#include "table.h"
#include "fpmsyncd/fpminterface.h"

#ifndef CFG_FDB_SYNC_TABLE_NAME
// TODO: drop once sonic-net/sonic-buildimage#30365 is merged.
#define CFG_FDB_SYNC_TABLE_NAME "FDB_SYNC"
#endif

/* The mode fpmsyncd runs, which fdbsyncd follows. */
#ifndef STATE_FDB_SYNC_TABLE_NAME
#define STATE_FDB_SYNC_TABLE_NAME "FDB_SYNC"
#endif

namespace swss {

/*
 * MAC (bridge FDB) synchronization with zebra over the FPM channel.
 *
 * Local direction : STATE_DB FDB_TABLE -> AF_BRIDGE RTM_NEWNEIGH/RTM_DELNEIGH -> zebra.
 * Remote direction: AF_BRIDGE RTM_NEWNEIGH/RTM_DELNEIGH from zebra -> APP_VXLAN_FDB_TABLE.
 *
 * Active only when CONFIG_DB FDB_SYNC|global mac_sync_mode is "fpm" at startup. The
 * mode is read once, as zebra reads --kernel-mac-ext-learn, so a change applies on
 * the next bgp restart, and is published in STATE_DB FDB_SYNC|global for fdbsyncd to
 * follow. In "kernel" mode every entry point is a no-op so behaviour is identical to
 * fdbsyncd's netlink path.
 */
class MacSync
{
public:
    MacSync(RedisPipeline *pipeline, DBConnector *stateDb, DBConnector *cfgDb);

    SubscriberStateTable *getStateFdbTable() { return &m_stateFdbTable; }
    SubscriberStateTable *getAppPortTable() { return &m_appPortTable; }

    /* APPL_DB PORT_TABLE updates: orchagent readiness for a held replay marker. */
    void processAppPort();

    /* STATE_DB FDB_TABLE updates: local MACs toward zebra. */
    void processStateFdb();

    /* Inbound AF_BRIDGE neighbour message from zebra: remote MACs toward APPL_DB. */
    void onMacMsg(struct nlmsghdr *h, int len);

    /* Inbound nexthop message from zebra. An FDB nexthop is an EVPN Ethernet
     * Segment destination rather than an L3 one, so it is consumed here and
     * must not reach the route path. Returns true when it was an FDB nexthop. */
    bool onFdbNhgMsg(struct nlmsghdr *h, int len);

    /* zebra finished replaying its remote MACs. */
    void onRemoteReplayEnd();

    void onFpmConnected(FpmInterface& fpm);
    void onFpmDisconnected();

    bool isFpmMode() const { return m_fpmMode; }

private:
    /* Local MACs already advertised to zebra, keyed "Vlan<id>:<mac>". */
    struct LocalMac
    {
        std::string port;
        bool isStatic;
        /* The ifindex zebra last heard for this MAC, 0 until it is sent. The
         * delete goes there, whatever port the entry names by then. */
        unsigned int ifindex;
    };

    /* An FDB nexthop is either a single remote VTEP or a group of other FDB
     * nexthop ids. Kept so a group can be validated against its members and
     * re-derived when one of them is withdrawn. */
    enum L2NhgType
    {
        L2_NHG_TYPE_VTEP,
        L2_NHG_TYPE_GROUP,
    };

    struct L2NhgInfo
    {
        L2NhgType type;
        std::string vtepIp;
        std::vector<uint32_t> memberIds;
    };

    void readCfgFdbSyncMode();
    bool isEthernetSegmentInterface(const std::string& ifname);
    void processStateFdbEntry(const KeyOpFieldsValuesTuple& entry);
    void sendLocalMac(const std::string& vlanName, const std::string& mac,
                      LocalMac& local, bool add);
    void loadLocalMacs();
    void loadRemoteMacs();
    uint32_t nextGeneration();
    void startLocalMacSession();
    void replayLocalMacs();
    bool isLocalMacViewComplete();
    void trySendReplayEnd();
    void sendReplayEnd();
    void publishL2NhgGroup(uint32_t nhid, const std::vector<uint32_t>& members);
    void publishPendingL2NhgGroups();

    ProducerStateTable m_vxlanFdbTable;
    Table m_vxlanFdbTableRead;
    ProducerStateTable m_l2NhgTable;
    SubscriberStateTable m_stateFdbTable;
    Table m_stateFdbTableRead;
    SubscriberStateTable m_appPortTable;
    Table m_cfgFdbSyncTableRead;
    Table m_cfgEvpnEsTable;
    Table m_stateFdbSyncTable;
    Table m_appPortTableRead;

    FpmInterface *m_fpmInterface {nullptr};
    bool m_fpmMode {false};

    /* An L3EvpnMH device always syncs MACs over FPM, whatever FDB_SYNC says. */
    bool m_l3EvpnMh {false};

    /* if_nametoindex(), replaceable so a test can take a port away. */
    std::function<unsigned int(const std::string&)> m_ifNameToIndex;

    /* Carried in nlmsg_seq so zebra can drop MACs left over from a previous
     * session once the replay ends. Kept in STATE_DB because it has to differ
     * from the one the previous fpmsyncd process sent. */
    uint32_t m_generation {0};

    std::map<std::string, LocalMac> m_localMacs;

    /* Remote MACs in APPL_DB: the ones this daemon wrote, and in fpm mode the
     * ones already there when it started. The end-of-replay sweep removes those
     * zebra did not replay; a withdrawal or move acts on the key, whoever wrote
     * the row. */
    std::set<std::string> m_remoteMacs;

    /* Remote MACs zebra mentioned since it connected. Entries in m_remoteMacs
     * missing from this set at end of replay no longer exist. */
    std::set<std::string> m_remoteMacsSeen;
    bool m_remoteReplayPending {false};

    /* The end-of-replay marker makes zebra drop every local MAC we did not just
     * replay, so it may only be sent once STATE_DB is known to hold the real
     * set. Held here until then. */
    bool m_replayEndPending {false};

    std::map<uint32_t, L2NhgInfo> m_l2Nhgs;

    /* Groups that named a member not seen yet, held until every member is known. */
    std::map<uint32_t, std::vector<uint32_t>> m_pendingL2NhgGroups;
};

}

#endif
