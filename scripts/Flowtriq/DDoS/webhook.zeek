##! Webhook integration for sending DDoS alerts to Flowtriq.

@load base/utils/active-http

module Flowtriq;

# Build a JSON payload string for the webhook.
# Zeek's scripting language does not have a built-in JSON serializer
# for ad-hoc records, so we construct the string manually.
function build_alert_json(attack_type: string, src: addr,
                          packet_count: count, window: interval): string
    {
    return fmt("{\"event\":\"ddos_alert\",\"attack_type\":\"%s\",\"source_ip\":\"%s\",\"packet_count\":%d,\"window_seconds\":%.0f,\"detected_at\":\"%.6f\",\"sensor\":\"%s\"}",
               attack_type, src, packet_count, interval_to_double(window),
               network_time(), gethostname());
    }

# Send the alert to the configured Flowtriq webhook.
function send_webhook_alert(attack_type: string, src: addr,
                            packet_count: count, window: interval)
    {
    if ( webhook_url == "" )
        return;

    local payload = build_alert_json(attack_type, src, packet_count, window);

    local curl_args = fmt("--header 'Content-Type: application/json'");

    if ( api_key != "" )
        curl_args = fmt("%s --header 'Authorization: Bearer %s'", curl_args, api_key);

    local req = ActiveHTTP::Request(
        $url = webhook_url,
        $method = "POST",
        $client_data = payload,
        $max_time = webhook_timeout,
        $addl_curl_args = curl_args
    );

    when [req, attack_type, src] ( local resp = ActiveHTTP::request(req) )
        {
        if ( resp$code != 200 && resp$code != 201 && resp$code != 202 )
            {
            Reporter::warning(fmt("Flowtriq webhook returned HTTP %d for %s alert (src %s)",
                                  resp$code, attack_type, src));
            }
        }
    timeout 60sec
        {
        Reporter::warning(fmt("Flowtriq webhook timed out for %s alert (src %s)",
                              attack_type, src));
        }
    }

# Wire up to the ddos_detected event from detect.zeek.
event ddos_detected(attack_type: string, src: addr,
                    packet_count: count, window: interval)
    {
    send_webhook_alert(attack_type, src, packet_count, window);
    }
