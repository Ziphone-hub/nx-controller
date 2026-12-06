# Preserve the outbound tag of an old remote rule-set. A plain direct
# outbound needs no detour field in the new HTTP client.
def http_client($outbounds; $tag):
    if $tag == "" or any($outbounds[]; . == {type: "direct", tag: $tag})
    then {engine: "go"}
    else {detour: $tag}
    end;

def migrate_rule_set($outbounds; $default_outbound):
    if type == "object" and .type == "remote" then
        if (.http_client == null or .http_client == "") then
            if (.download_detour // "") != "" then
                .http_client = http_client($outbounds; .download_detour)
            elif $generated_by_podkop then
                .http_client = http_client($outbounds; $default_outbound)
            else . end
        else . end
        | del(.download_detour)
    else . end;

if length == 1 and (.[0] | type == "object") then .[0]
else error("Expected one sing-box configuration object") end
| if (.dns | type) == "object" then del(.dns.independent_cache) else . end
| if (.route.rule_set | type) == "array" then
      (.outbounds // []) as $outbounds
      | (.route.final // $outbounds[0].tag // "") as $default_outbound
      | .route.rule_set |= map(migrate_rule_set($outbounds; $default_outbound))
  else . end
