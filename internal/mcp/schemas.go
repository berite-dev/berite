package mcp

// JSON Schemas (2020-12, the MCP default dialect) of the tools' arguments and results. The result schemas describe the
// REST JSON the tools pass on (scanRow, findingRow, repoRow in internal/scan); TestToolsVsREST validates real results
// against them.

const noArgs = `{"type":"object","additionalProperties":false}`

const idIn = `{"type":"object","properties":{"id":{"type":"integer","minimum":1,"maximum":9007199254740991}},` +
	`"required":["id"],"additionalProperties":false}`

const cursorArg = `"cursor":{"type":"string","description":"next_cursor of the previous page; omit for the first page"}`

const listScansIn = `{"type":"object","properties":{` +
	`"status":{"type":"string","enum":["queued","running","done","failed","canceled"]},` +
	`"limit":{"type":"integer","minimum":1,"maximum":100,"default":20},` + cursorArg + `},"additionalProperties":false}`

const listFindingsIn = `{"type":"object","properties":{` +
	`"status":{"type":"string","enum":["open","fixed","ignored","all"],"description":"default all"},` +
	`"kind":{"type":"string","enum":["secret","dependency","iac","license","dast","sast","cloud","crypto","all"]},` +
	`"reachable":{"type":"string","enum":["true","false","unknown"],"description":"govulncheck's verdict on Go dependencies"},` +
	`"kev":{"type":"boolean","description":"true: only vulnerabilities in CISA's Known Exploited Vulnerabilities catalog"},` +
	`"scan":{"type":"integer","minimum":1,"description":"a scan id: only the findings that scan saw last (last_seen_scan_id)"},` +
	`"sort":{"type":"string","enum":["risk"],"description":"risk: highest risk first (unrated last); default newest first"},` +
	`"limit":{"type":"integer","minimum":1,"maximum":200,"default":50},` + cursorArg + `},"additionalProperties":false}`

const startScanIn = `{"type":"object","properties":{` +
	`"path":{"type":"string","description":"a directory under BERITE_SCAN_ROOT, relative to it or absolute"},` +
	`"include_untracked":{"type":"boolean","description":"path in a git work tree: also scan files git does not track"},` +
	`"repo_id":{"type":"integer","description":"a registered repo (list_repos)"},` +
	`"ref":{"type":"string","description":"with repo_id: a branch, a tag, a full 40-character commit sha or HEAD (default)"},` +
	`"image":{"type":"string","description":"an image already in the host's Docker, name:tag or ID (never pulled), or a line of BERITE_SCAN_REGISTRY_IMAGES with the registry's host in front, exactly as list_scans shows it (harbor.example.com/tools/api:v2.*): its image is downloaded from that registry"},` +
	`"target":{"type":"string","description":"a DAST target URL whose origin is on BERITE_DAST_TARGETS"},` +
	`"cloud":{"type":"string","enum":["aws","azure","gcp","oci"]}},"additionalProperties":false}`

const statusIn = `{"type":"object","properties":{` +
	`"id":{"type":"integer","minimum":1,"maximum":9007199254740991},` +
	`"status":{"type":"string","enum":["ignored","open"],"description":"ignored: hide it as triaged; open: restore it"},` +
	`"reason":{"type":"string","enum":["false_positive","accepted_risk"],"description":"required with ignored"},` +
	`"note":{"type":"string","minLength":1,"maxLength":490,"description":"required with ignored: why; stored as [via MCP] <note>"}},` +
	`"required":["id","status"],"additionalProperties":false}`

const (
	str     = `{"type":"string"}`
	strNull = `{"type":["string","null"]}`
	intNull = `{"type":["integer","null"]}`
	numNull = `{"type":["number","null"]}`
	objNull = `{"type":["object","null"]}`
	boolNul = `{"type":["boolean","null"]}`
	strs    = `{"type":"array","items":{"type":"string"}}`
)

const findingSchema = `{"type":"object","required":["id","asset","kind","scanner","rule_id","title","file","severity","status"],"properties":{` +
	`"id":{"type":"integer"},"asset":` + str + `,"kind":` + str + `,"scanner":` + str + `,"rule_id":` + str + `,"title":` + str +
	`,"file":` + str + `,"line":` + intNull + `,"purl":` + strNull +
	`,"severity":{"enum":["critical","high","medium","low","info"]},"status":{"enum":["open","fixed","ignored"]}` +
	`,"first_seen":` + str + `,"last_seen":` + str + `,"last_seen_scan_id":{"type":"integer"},"fixed_at":` + strNull +
	`,"reopened_at":` + strNull + `,"reopen_count":{"type":"integer"},"fixed_in":` + strs +
	`,"ignored_reason":` + strNull + `,"ignored_note":` + strNull + `,"ignored_at":` + strNull + `,"fingerprint":` + str +
	`,"sources":{"type":"array","items":{"type":"object","properties":{"scanner":` + str + `,"rule_id":` + str + `}}}` +
	`,"aliases":` + strs + `,"vex":` + objNull +
	`,"description":` + strNull + `,"resource":` + strNull + `,"resolution":` + strNull + `,"references":` + strs +
	`,"license":` + strNull + `,"url":` + strNull + `,"method":` + strNull + `,"parameter":` + strNull + `,"evidence":` + strNull +
	`,"cwe":` + strs + `,"snippet":` + strNull + `,"confidence":` + strNull + `,"reachable":` + boolNul +
	`,"account":` + strNull + `,"region":` + strNull + `,"service":` + strNull + `,"compliance":` + objNull +
	`,"kev":` + boolNul + `,"kev_ransomware":` + boolNul + `,"kev_added":` + strNull + `,"epss":` + numNull +
	`,"epss_percentile":` + numNull + `,"risk":` + numNull + `}}`

const scanSchema = `{"type":"object","required":["id","status","type","created_at"],"properties":{` +
	`"id":{"type":"integer"},"path":` + strNull + `,"target":` + strNull + `,"repo":` + strNull + `,"repo_id":` + intNull +
	`,"ref":` + strNull + `,"commit":` + strNull + `,"pr":` + intNull + `,"image":` + strNull + `,"image_digest":` + strNull +
	`,"cloud":` + strNull + `,"cloud_accounts":{"type":["array","null"],"items":{"type":"string"}},"cloud_results":` + objNull +
	`,"scanner":` + str + `,"type":{"enum":["scan","import","sbom","registry","vm"]},"registry":` + objNull + `,"include_untracked":{"type":"boolean"}` +
	`,"status":{"enum":["queued","running","done","failed","canceled"]},"error":` + strNull +
	`,"findings":` + intNull + `,"findings_by_kind":` + objNull + `,"new_findings":` + intNull + `,"fixed_findings":` + intNull +
	`,"reopened_findings":` + intNull + `,"raw_findings":` + intNull + `,"dup_ratio":` + numNull +
	`,"unchecked_dependencies":` + intNull + `,"coverage_gaps":{"type":["array","null"]},"sast_not_reported":` + objNull +
	`,"ignore_file":` + objNull + `,"vex":` + objNull + `,"crypto":` + objNull +
	`,"progress":{"type":["object","null"],"properties":{"total":{"type":"integer"},"done":{"type":"integer"},"running":` + strs +
	`,"updated_at":` + str + `}}` +
	`,"created_at":` + str + `,"started_at":` + strNull + `,"finished_at":` + strNull + `,"next_rescan_at":` + strNull + `}}`

const scanOut = scanSchema

const listScansOut = `{"type":"object","required":["scans","next_cursor"],"properties":{"scans":{"type":"array","items":` +
	scanSchema + `},"next_cursor":{"type":["string","null"],"description":"pass as cursor for the next page; null: last page"}}}`

const listFindingsOut = `{"type":"object","required":["findings","next_cursor"],"properties":{"findings":{"type":"array","items":` +
	findingSchema + `},"next_cursor":{"type":["string","null"],"description":"pass as cursor for the next page; null: last page"}}}`

const reposOut = `{"type":"object","required":["repos","providers"],"properties":{` +
	`"repos":{"type":"array","items":{"type":"object","required":["id","provider","url"],"properties":{"id":{"type":"integer"},` +
	`"provider":{"enum":["github","gitlab","gitea"]},"url":` + str + `,"full_name":` + str + `,"created_at":` + str + `}}},` +
	`"providers":{"type":"array","items":{"type":"object","properties":{"name":` + str + `,"host":` + str +
	`,"token_set":` + boolNul + `,"webhook":{"type":"boolean"},"since":` + strNull + `,"checked_at":` + strNull +
	`,"check_error":{"enum":["refused","unreachable",null]}}}},"worker":{"enum":["running","starting","stopped"]}}}`

const startScanOut = `{"type":"object","required":["id","status"],"properties":{"id":{"type":"integer"},"status":{"const":"queued"}}}`

const fixOut = `{"type":"object","required":["finding_id","kind","rule_id","title","severity","file","how_to_fix"],"properties":{` +
	`"finding_id":{"type":"integer"},"kind":` + str + `,"status":` + str + `,"rule_id":` + str + `,"title":` + str + `,"cwe":` + strs +
	`,"severity":` + str + `,"confidence":` + strNull + `,"file":` + str + `,"line":` + intNull + `,"snippet":` + strNull +
	`,"description":` + strNull + `,"references":` + strs +
	`,"fix_hint":{"type":["string","null"],"description":"the rule's or check's own fix text"}` +
	`,"dependency":{"type":["object","null"],"required":["package","installed","fixed_in","manifest","advisories"],"properties":{` +
	`"package":` + str + `,"installed":` + str + `,"purl":` + strNull + `,"fixed_in":` + strs + `,"manifest":` + strNull +
	`,"advisories":{"type":"array","items":{"type":"object","properties":{"id":` + str + `,"url":` + str + `}}}}}` +
	`,"how_to_fix":{"type":"string","description":"one plain sentence built from the fields above"}}}`
