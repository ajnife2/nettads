##! ===========================================================================
##!  ids-config.zeek  -  Zeek configuration for the ML-based NIDS project
##! ===========================================================================
##!  Usage:
##!     Live capture :  zeek -i eth0 ~/zeek-ids/zeek/ids-config.zeek
##!     Offline pcap :  zeek -r capture.pcap ~/zeek-ids/zeek/ids-config.zeek
##!
##!  Zeek ALWAYS loads its "base" scripts automatically; those already produce
##!  the core logs we need (conn.log, dns.log, http.log, ssl.log, files.log,
##!  weird.log, ...). This file only *tunes* Zeek's behaviour for our use case.
##! ===========================================================================

# ---------------------------------------------------------------------------
# 1) Load Zeek's standard "site policy" (what production deployments load).
#    Adds notice.log (Zeek's own alerts), software.log, known_hosts.log,
#    known_services.log, SSH brute-force detection, SQL-injection detection,
#    file hashing, etc.
# ---------------------------------------------------------------------------
@load local

# ---------------------------------------------------------------------------
# 2) Enable the built-in port/address scan detector. It is commented out in
#    local.zeek because it is expensive on large networks (irrelevant for us).
#    Produces Scan::Port_Scan / Scan::Address_Scan entries in notice.log ->
#    a rule-based baseline we can compare our ML detector against.
# ---------------------------------------------------------------------------
#@load misc/scan

# ---------------------------------------------------------------------------
# 3) Log format: JSON (one object per line) instead of tab-separated text.
#    - Same field names as the TSV format.
#    - Python parses it with json.loads(); no header handling needed.
#    - NOTE: in JSON mode, unset fields are simply OMITTED from the object
#      (in TSV they appear as "-"). Our Python parser will handle both.
# ---------------------------------------------------------------------------
redef LogAscii::use_json = T;

# Timestamps as epoch seconds (float): easiest for pandas and time-window
# features. (Use JSON::TS_ISO8601 if you want human-readable timestamps.)
redef LogAscii::json_timestamps = JSON::TS_EPOCH;

# ---------------------------------------------------------------------------
# 4) Write all logs into ONE fixed directory, wherever Zeek is started from.
#    *** EDIT THIS to your absolute path (run `echo $HOME` to find it). ***
#    NOTE: each offline (-r) run overwrites the files in this directory.
# ---------------------------------------------------------------------------
redef Log::default_logdir = "/home/hp_mrexpensive/zeek-ids/data/zeek_logs";
# ---------------------------------------------------------------------------
# 5) Define which address ranges are "ours". Fills the local_orig/local_resp
#    columns in conn.log (inbound vs outbound = a useful feature later) and
#    is required by several policy scripts (e.g. SSH brute-force detection).
# ---------------------------------------------------------------------------
redef Site::local_nets = {
    10.0.0.0/8,
    172.16.0.0/12,      # WSL2's NAT network usually lives here
    192.168.0.0/16,
};

# ---------------------------------------------------------------------------
# 6) Ignore bad checksums. Laptop NICs do "checksum offloading": the kernel
#    hands outgoing packets to the card with an unfinished checksum and the
#    capture library sees them *before* the card fixes them. Without this,
#    Zeek would treat much of our own traffic as corrupt and ignore it.
#    (Equivalent to the -C command-line flag.)
# ---------------------------------------------------------------------------
redef ignore_checksums = T;
