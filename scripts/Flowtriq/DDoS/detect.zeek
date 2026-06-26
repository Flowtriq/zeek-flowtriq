##! DDoS detection logic for SYN floods, UDP floods, and ICMP floods.

@load base/frameworks/notice

module Flowtriq;

export {
    redef enum Notice::Type += {
        ## Raised when a SYN flood is detected from a single source.
        SYN_Flood,
        ## Raised when a UDP flood is detected from a single source.
        UDP_Flood,
        ## Raised when an ICMP flood is detected from a single source.
        ICMP_Flood,
    };

    ## Event raised when any DDoS attack is detected, before the
    ## webhook is called. Can be handled by other scripts for
    ## custom processing.
    global ddos_detected: event(attack_type: string, src: addr,
                                packet_count: count, window: interval);
}

# Per-source packet counters for the current measurement window.
global syn_counts: table[addr] of count = {} &default=0;
global udp_counts: table[addr] of count = {} &default=0;
global icmp_counts: table[addr] of count = {} &default=0;

# Cooldown tracking: last alert time per (source, attack_type).
global last_alert: table[addr, string] of time = {};

# Check whether we are still in cooldown for a given source and attack type.
function in_cooldown(src: addr, attack_type: string): bool
    {
    if ( [src, attack_type] in last_alert )
        {
        if ( network_time() - last_alert[src, attack_type] < alert_cooldown )
            return T;
        }
    return F;
    }

# Record that an alert was just sent.
function mark_alerted(src: addr, attack_type: string)
    {
    last_alert[src, attack_type] = network_time();
    }

# Reset all counters on a timer aligned to the measurement window.
event reset_counters()
    {
    syn_counts = table();
    udp_counts = table();
    icmp_counts = table();

    schedule measurement_window { reset_counters() };
    }

event zeek_init()
    {
    schedule measurement_window { reset_counters() };
    }

# --- SYN flood detection ---

# Track half-open connections (SYN without SYN+ACK).
event new_connection(c: connection)
    {
    if ( c$conn$proto != tcp )
        return;

    local src = c$id$orig_h;
    syn_counts[src] += 1;

    if ( syn_counts[src] >= syn_flood_threshold && ! in_cooldown(src, "syn_flood") )
        {
        mark_alerted(src, "syn_flood");
        event ddos_detected("syn_flood", src, syn_counts[src], measurement_window);

        if ( raise_notices )
            {
            NOTICE([$note=SYN_Flood,
                     $src=src,
                     $msg=fmt("SYN flood detected from %s: %d new connections in %s",
                              src, syn_counts[src], measurement_window),
                     $identifier=fmt("syn-flood-%s", src),
                     $suppress_for=alert_cooldown]);
            }
        }
    }

# --- UDP flood detection ---

event udp_request(u: connection)
    {
    local src = u$id$orig_h;
    udp_counts[src] += 1;

    if ( udp_counts[src] >= udp_flood_threshold && ! in_cooldown(src, "udp_flood") )
        {
        mark_alerted(src, "udp_flood");
        event ddos_detected("udp_flood", src, udp_counts[src], measurement_window);

        if ( raise_notices )
            {
            NOTICE([$note=UDP_Flood,
                     $src=src,
                     $msg=fmt("UDP flood detected from %s: %d packets in %s",
                              src, udp_counts[src], measurement_window),
                     $identifier=fmt("udp-flood-%s", src),
                     $suppress_for=alert_cooldown]);
            }
        }
    }

# --- ICMP flood detection ---

event icmp_echo_request(c: connection, info: icmp_info, id: count, seq: count, payload: string)
    {
    local src = c$id$orig_h;
    icmp_counts[src] += 1;

    if ( icmp_counts[src] >= icmp_flood_threshold && ! in_cooldown(src, "icmp_flood") )
        {
        mark_alerted(src, "icmp_flood");
        event ddos_detected("icmp_flood", src, icmp_counts[src], measurement_window);

        if ( raise_notices )
            {
            NOTICE([$note=ICMP_Flood,
                     $src=src,
                     $msg=fmt("ICMP flood detected from %s: %d echo requests in %s",
                              src, icmp_counts[src], measurement_window),
                     $identifier=fmt("icmp-flood-%s", src),
                     $suppress_for=alert_cooldown]);
            }
        }
    }
