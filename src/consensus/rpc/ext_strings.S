/* Read-only JSON & method string literals for src/consensus/rpc/extended.S (zero code). */
#include "mako/abi.inc"

SECTION_RODATA

.globl SYM(mako_ext_m_healthz)
SYM(mako_ext_m_healthz):
    .ascii "healthz"

.globl SYM(mako_ext_m_cond_en)
SYM(mako_ext_m_cond_en):
    .ascii "admin_conductorEnabled"

.globl SYM(mako_ext_m_rec_mode)
SYM(mako_ext_m_rec_mode):
    .ascii "admin_recoverMode"

.globl SYM(mako_ext_m_set_rec)
SYM(mako_ext_m_set_rec):
    .ascii "admin_setRecoverMode"

.globl SYM(mako_ext_m_ovrd_ldr)
SYM(mako_ext_m_ovrd_ldr):
    .ascii "admin_overrideLeader"

.globl SYM(mako_ext_m_p2p_self)
SYM(mako_ext_m_p2p_self):
    .ascii "opp2p_self"

.globl SYM(mako_ext_m_p2p_peers)
SYM(mako_ext_m_p2p_peers):
    .ascii "opp2p_peers"

.globl SYM(mako_ext_m_p2p_stats)
SYM(mako_ext_m_p2p_stats):
    .ascii "opp2p_peerStats"

.globl SYM(mako_ext_m_p2p_blk)
SYM(mako_ext_m_p2p_blk):
    .ascii "opp2p_blockPeer"

.globl SYM(mako_ext_m_p2p_unblk)
SYM(mako_ext_m_p2p_unblk):
    .ascii "opp2p_unblockPeer"

.globl SYM(mako_ext_m_p2p_lst)
SYM(mako_ext_m_p2p_lst):
    .ascii "opp2p_listBlockedPeers"

.globl SYM(mako_ext_m_p2p_prot)
SYM(mako_ext_m_p2p_prot):
    .ascii "opp2p_protectPeer"

.globl SYM(mako_ext_m_p2p_unprot)
SYM(mako_ext_m_p2p_unprot):
    .ascii "opp2p_unprotectPeer"

.globl SYM(mako_ext_j_true)
SYM(mako_ext_j_true):
    .ascii "true"

.globl SYM(mako_ext_j_false)
SYM(mako_ext_j_false):
    .ascii "false"

.globl SYM(mako_ext_j_null)
SYM(mako_ext_j_null):
    .ascii "null"

.globl SYM(mako_ext_j_healthz)
SYM(mako_ext_j_healthz):
    .ascii "{\"version\":\"mako-0.1.0\"}"

.globl SYM(mako_ext_j_sc0)
SYM(mako_ext_j_sc0):
    .ascii "{\"gossip\":{\"total\":"

.globl SYM(mako_ext_j_sc1)
SYM(mako_ext_j_sc1):
    .ascii ",\"blocks\":{\"timeInMesh\":0,\"firstMessageDeliveries\":"

.globl SYM(mako_ext_j_sc2)
SYM(mako_ext_j_sc2):
    .ascii ",\"meshMessageDeliveries\":"

.globl SYM(mako_ext_j_sc3)
SYM(mako_ext_j_sc3):
    .ascii ",\"invalidMessageDeliveries\":"

.globl SYM(mako_ext_j_sc4)
SYM(mako_ext_j_sc4):
    .ascii "},\"IPColocationFactor\":0,\"behavioralPenalty\":0},"
    .ascii "\"reqResp\":{\"validResponses\":0,\"errorResponses\":0,\"rejectedPayloads\":0}}"

.globl SYM(mako_ext_j_pi0)
SYM(mako_ext_j_pi0):
    .ascii "{\"peerID\":"

.globl SYM(mako_ext_j_pi1)
SYM(mako_ext_j_pi1):
    .ascii ",\"nodeID\":"

.globl SYM(mako_ext_j_pi2)
SYM(mako_ext_j_pi2):
    .ascii ",\"userAgent\":\"mako/0.1.0\",\"protocolVersion\":\"/opstack/1.0.0\","
    .ascii "\"addresses\":[],\"connectedness\":1,\"direction\":0,\"protected\":"

.globl SYM(mako_ext_j_pi3)
SYM(mako_ext_j_pi3):
    .ascii ",\"chainID\":"

.globl SYM(mako_ext_j_pi4)
SYM(mako_ext_j_pi4):
    .ascii ",\"latency\":0,\"gossipBlocks\":true,\"scores\":"

.globl SYM(mako_ext_j_ps0)
SYM(mako_ext_j_ps0):
    .ascii "{\"connected\":"

.globl SYM(mako_ext_j_ps1)
SYM(mako_ext_j_ps1):
    .ascii ",\"table\":"

.globl SYM(mako_ext_j_ps2)
SYM(mako_ext_j_ps2):
    .ascii ",\"blocksTopic\":"

.globl SYM(mako_ext_j_ps3)
SYM(mako_ext_j_ps3):
    .ascii ",\"blocksTopicV2\":"

.globl SYM(mako_ext_j_ps4)
SYM(mako_ext_j_ps4):
    .ascii ",\"blocksTopicV3\":"

.globl SYM(mako_ext_j_ps5)
SYM(mako_ext_j_ps5):
    .ascii ",\"blocksTopicV4\":"

.globl SYM(mako_ext_j_ps6)
SYM(mako_ext_j_ps6):
    .ascii ",\"banned\":"

.globl SYM(mako_ext_j_ps7)
SYM(mako_ext_j_ps7):
    .ascii ",\"known\":"

.globl SYM(mako_ext_j_ps8)
SYM(mako_ext_j_ps8):
    .ascii ",\"maxPeerCount\":32}"

.globl SYM(mako_ext_j_pd0)
SYM(mako_ext_j_pd0):
    .ascii "{\"totalConnected\":"

.globl SYM(mako_ext_j_pd1)
SYM(mako_ext_j_pd1):
    .ascii ",\"peers\":{"

.globl SYM(mako_ext_j_pd2)
SYM(mako_ext_j_pd2):
    .ascii "},\"bannedPeers\":"

.globl SYM(mako_ext_j_pd3)
SYM(mako_ext_j_pd3):
    .ascii ",\"bannedIPS\":[],\"bannedSubnets\":[]}"
