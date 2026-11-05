TAB=$(printf '\t')
NFT_BIN=/tmp/work/bin/nft
NFT_TABLE=socat_reforged
RUNDIR=/tmp/repo/tests/host/.work-traffic/run
DESF=$RUNDIR/desired
TRAFDIR=$RUNDIR/traffic
TRAFMAP=$RUNDIR/traffic.map
TRAFSPEC=$RUNDIR/traffic.spec
TRAFOK=$RUNDIR/traffic.ok
TR_BIN=/usr/bin/tr
AWK_BIN=/usr/bin/awk
NFT_CALLS=/tmp/repo/tests/host/.work-traffic/nft.calls
NFT_SCRIPT=/tmp/repo/tests/host/.work-traffic/loaded.nft
export NFT_CALLS NFT_SCRIPT
log() { :; }
log_rate() { :; }
