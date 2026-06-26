##! Configuration for Flowtriq DDoS detection.

module Flowtriq;

export {
    ## Flowtriq webhook URL for sending DDoS alerts.
    ## Obtain this from your Flowtriq dashboard at https://flowtriq.com
    option webhook_url = "" &redef;

    ## Optional API key for authenticating with the Flowtriq webhook.
    option api_key = "" &redef;

    ## SYN flood detection threshold: number of SYN packets from a single
    ## source within the measurement window before an alert fires.
    option syn_flood_threshold: count = 1000 &redef;

    ## UDP flood detection threshold: number of UDP packets from a single
    ## source within the measurement window before an alert fires.
    option udp_flood_threshold: count = 2000 &redef;

    ## ICMP flood detection threshold: number of ICMP packets from a single
    ## source within the measurement window before an alert fires.
    option icmp_flood_threshold: count = 1000 &redef;

    ## Measurement window for counting packets per source.
    ## Counters reset after each window expires.
    option measurement_window = 30sec &redef;

    ## Cooldown period after an alert fires for a given source
    ## before another alert of the same type can fire for that source.
    ## Prevents flooding your webhook with duplicate alerts.
    option alert_cooldown = 5min &redef;

    ## Whether to also raise Zeek notices (in addition to webhook alerts).
    option raise_notices = T &redef;

    ## HTTP timeout for webhook requests.
    option webhook_timeout = 30sec &redef;
}
