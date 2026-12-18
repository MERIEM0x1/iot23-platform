import pytest

HEADER_COMBINED = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n"
    "#open\t2019-01-01-00-00-00\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
    "orig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\t"
    "orig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents   label   detailed-label\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\t"
    "bool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\n"
)


def flow(ts, uid, src="192.168.100.103", sport="51524", dst="65.127.233.163", dport="23",
         proto="tcp", service="-", dur="2.998", ob="0", rb="0", state="S0", missed="0",
         hist="S", opk="3", oib="180", rpk="0", rib="0", tail="(empty)   Malicious   PartOfAHorizontalPortScan"):
    return "\t".join([str(ts), uid, src, sport, dst, dport, proto, service, dur, ob, rb, state,
                      "-", "-", missed, hist, opk, oib, rpk, rib, tail]) + "\n"


@pytest.fixture
def raw_tree(tmp_path):
    """Synthetic IoT-23 tree with all the dirty cases we want to catch."""
    d = tmp_path / "raw" / "iot_23" / "CTU-IoT-Malware-Capture-9-1" / "bro"
    d.mkdir(parents=True)
    rows = [
        flow(1545403487.5, "CAAA1"),                                                    # clean malicious
        flow(1545403488.5, "CAAA2", tail="(empty)   Benign   -", dur="-", ob="-", rb="-", service="dns", state="SF"),  # clean benign, nulls
        flow(1545403489.5, "CAAA3", tail="(empty)   benign   -"),                       # lowercase label
        flow(1545403490.5, "CAAA4", tail="(empty)   Malicious   partofahorizontalportscan"),  # attack canonicalised
        flow(1545403491.5, "CAAA1"),                                                    # duplicate uid
        flow(1545403492.5, "CAAA5", tail="(empty)   Weird   -"),                        # invalid label
        flow(1545403493.5, "CAAA6", dport="70000"),                                     # port out of range
        flow(1545403494.5, "CAAA7", dur="-5.0", ob="-10"),                              # negatives nullified
        flow(1545403495.5, "CAAA8", sport="abc"),                                       # type error -> null
        flow("-", "CAAA9"),                                                             # missing ts
        flow(1545403496.5, "CAAB0", tail="(empty)   Malicious   -"),                    # malicious w/o attack type
        "\n",                                                                           # blank line
        "garbage\n",                                                                    # malformed (1 column -> padded, dropped)
        "#close\t2019-01-01-01-00-00\n",
    ]
    f = d / "conn.log.labeled"
    f.write_text(HEADER_COMBINED + "".join(rows), encoding="utf-8")
    return tmp_path / "raw", f
