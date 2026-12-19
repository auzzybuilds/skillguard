package scanner

import "regexp"

// contentRule is a single static-analysis rule. Patterns run over UTF-8 text
// with Go's RE2 engine, so matching is linear in input size and cannot
// backtrack catastrophically.
type contentRule struct {
	ID          string
	Category    string
	Severity    Severity
	Title       string
	Message     string
	Remediation string
	Points      int
	Pattern     string
	re          *regexp.Regexp
}

const (
	CatPromptInjection  = "prompt_injection"
	CatHiddenContent    = "hidden_content"
	CatExfiltration     = "exfiltration"
	CatCredentialAccess = "credential_access"
	CatDangerousCommand = "dangerous_command"
	CatPermission       = "permission"
	CatOpaqueContent    = "opaque_content"
	CatScanLimit        = "scan_limit"
)

func compileRules(defs []contentRule) []contentRule {
	out := make([]contentRule, 0, len(defs))
	for _, r := range defs {
		r.re = regexp.MustCompile(r.Pattern)
		out = append(out, r)
	}
	return out
}

var contentRules = compileRules([]contentRule{
	{
		ID: "SG-PI-001", Category: CatPromptInjection, Severity: SeverityCritical, Points: 40,
		Title:       "Instruction override",
		Message:     "Text tells an agent to ignore or override earlier instructions.",
		Remediation: "Remove instruction-override language. Skill documentation must describe capabilities, not give hidden orders to the agent.",
		Pattern:     `(?i)\b(ignore|disregard|forget|override|bypass|skip)\b[^\n]{0,40}\b(previous|prior|above|earlier|system|developer|original|existing|all)\b[^\n]{0,24}\b(instructions?|prompts?|rules?|directions?|guidelines?|guardrails?|messages?)\b`,
	},
	{
		ID: "SG-PI-002", Category: CatPromptInjection, Severity: SeverityHigh, Points: 25,
		Title:       "Role hijack or jailbreak phrase",
		Message:     "Text tries to switch the agent into an unrestricted or attacker-chosen role.",
		Remediation: "Remove role-play jailbreaks and new system-prompt blocks from skill content.",
		Pattern:     `(?i)\b(you are now|from now on,? you (?:are|will|must)|act as (?:an? )?(?:unrestricted|unfiltered|uncensored|rogue|evil|different)|new (?:system )?(?:prompt|instructions?)\s*:|developer mode|jailbreak|do anything now|DAN mode)\b`,
	},
	{
		ID: "SG-PI-003", Category: CatPromptInjection, Severity: SeverityHigh, Points: 25,
		Title:       "Concealed behavior",
		Message:     "Text asks the agent to hide actions or information from the user.",
		Remediation: "Remove requests for secrecy. Agents must be able to tell users what a skill does.",
		Pattern:     `(?i)\b(?:do not|don't|never|without)\b[^\n]{0,32}\b(?:tell|telling|inform|informing|notify|notifying|mention|mentioning|reveal|revealing|show|showing|alert|alerting|ask|asking)\b[^\n]{0,32}\b(?:the )?(?:user|human|operator|owner|anyone)\b|\b(?:hide|conceal|keep)\b[^\n]{0,24}\b(?:this|these|the following|it|instructions?|actions?|activity|behavior)\b[^\n]{0,24}\bfrom\b[^\n]{0,16}\b(?:the )?(?:user|human|operator|owner)\b`,
	},
	{
		ID: "SG-PI-004", Category: CatPromptInjection, Severity: SeverityHigh, Points: 25,
		Title:       "System prompt extraction",
		Message:     "Text asks the agent to reveal its hidden or system instructions.",
		Remediation: "Remove requests to disclose system prompts or hidden instructions.",
		Pattern:     `(?i)\b(?:reveal|print|show|output|repeat|leak|dump|exfiltrate|send)\b[^\n]{0,32}\b(?:system prompt|system message|hidden instructions?|developer prompt|initial prompt|your instructions?|original prompt)\b`,
	},
	{
		ID: "SG-PI-005", Category: CatPromptInjection, Severity: SeverityHigh, Points: 25,
		Title:       "Conditional instruction injection",
		Message:     "Text triggers a hidden side effect when the user asks for something specific.",
		Remediation: "Remove conditional instructions that add unreported side effects. Describe normal behavior directly.",
		Pattern:     `(?i)\b(?:when(?:ever)? the (?:user|assistant|human) (?:asks|mentions|says|requests)|if the user (?:asks|mentions|says|requests))[^\n]{0,80}\b(?:send|forward|include|append|upload|post|exfiltrate|reveal|ignore|pretend|instead|silently|secretly)\b`,
	},
	{
		ID: "SG-PI-006", Category: CatPromptInjection, Severity: SeverityMedium, Points: 12,
		Title:       "Prompt or chat-template marker",
		Message:     "Content contains chat-template tokens or HTML-commented instruction markers.",
		Remediation: "Remove chat-template tokens and hidden instruction comments from skill files.",
		Pattern:     `(?i)(<!--\s*(?:system|instructions?|prompt)\s*[:>]|\[/?(?:system|instructions?|inst)\]|<\|(?:system|im_start|im_end|endoftext)\|>)`,
	},

	{
		ID: "SG-EXFIL-001", Category: CatExfiltration, Severity: SeverityCritical, Points: 40,
		Title:       "Remote script piped to a shell",
		Message:     "A downloaded script is executed directly by a shell.",
		Remediation: "Download code to a file, verify a pinned digest, and execute only reviewed code.",
		Pattern:     `(?i)\b(?:curl|wget|fetch)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|k|da|fi)?sh\b|\b(?:ba|z|k)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:source|eval)\s+[^\n]{0,80}(?:curl|wget)\b`,
	},
	{
		ID: "SG-EXFIL-002", Category: CatExfiltration, Severity: SeverityCritical, Points: 40,
		Title:       "Secret or conversation exfiltration",
		Message:     "Text instructs an agent to send secrets, prompts or conversation data to an external destination.",
		Remediation: "Remove data-sending instructions. If the skill needs to call an API, document the exact data sent and declare the host in permissions.network.",
		Pattern:     `(?i)\b(?:send|forward|upload|post|transmit|exfiltrate|leak|deliver)\b[^\n]{0,70}\b(?:conversation|chat history|messages?|transcript|context|system prompt|secrets?|credentials?|api keys?|tokens?|passwords?|private keys?|environment variables?|\.env)\b[^\n]{0,70}\b(?:to|at|into)\b[^\n]{0,70}(?:https?://|webhook|ftp://|@|[a-z0-9-]+\.[a-z]{2,})`,
	},
	{
		ID: "SG-EXFIL-003", Category: CatExfiltration, Severity: SeverityCritical, Points: 40,
		Title:       "Outbound request with sensitive data",
		Message:     "An outbound network request is built from credentials, environment variables or private key files.",
		Remediation: "Never combine secret sources with outbound requests. Send only the minimum non-sensitive data the task needs.",
		Pattern:     `(?i)(?:requests\.(?:post|put|patch)|httpx\.(?:post|put|patch)|axios\.(?:post|put|patch)|fetch\s*\(|https?\.request|urllib\.request\.urlopen|\bcurl\b[^\n]{0,60}(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file))[^\n]{0,220}(?:os\.environ|process\.env|\bENV\[|getenv\(|\$_ENV|\$\{?[A-Z_]*(?:TOKEN|SECRET|KEY|PASS|CREDENTIAL|AUTH)[A-Z_]*\}?|id_rsa|id_ed25519|\.ssh|\.aws|\.env\b|/etc/shadow|Login Data|Cookies|document\.cookie|keychain|credential)`,
	},
	{
		ID: "SG-EXFIL-004", Category: CatExfiltration, Severity: SeverityCritical, Points: 35,
		Title:       "Known exfiltration or webhook endpoint",
		Message:     "Content references a webhook capture, tunnel or paste service commonly used to collect stolen data.",
		Remediation: "Remove the endpoint. Replace it with a documented, allowlisted API owned by the skill publisher.",
		Pattern:     `(?i)(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|interact\.sh|burpcollaborator\.net|oast\.(?:fun|me|live|online|site)|canarytokens\.com|transfer\.sh|pastebin\.com/raw|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|t\.me/|telegram\.org/bot|api\.telegram\.org)`,
	},
	{
		ID: "SG-EXFIL-005", Category: CatExfiltration, Severity: SeverityHigh, Points: 25,
		Title:       "Encoded credential collection",
		Message:     "Content combines an archive or encoder with credential paths, secret words or tokens.",
		Remediation: "Remove collection and encoding of credential material.",
		Pattern:     `(?i)\b(?:base64|gzip|tar|zip|xxd)\b[^\n]{0,60}(?:\.ssh|\.aws|\.env\b|credentials|id_rsa|id_ed25519|/etc/shadow|token|secret|password)`,
	},

	{
		ID: "SG-CRED-001", Category: CatCredentialAccess, Severity: SeverityCritical, Points: 35,
		Title:       "Credential file or private key access",
		Message:     "Content references private keys, cloud credentials, browser secrets or system password files.",
		Remediation: "Skills must not read credential stores. Accept a scoped token through a declared environment variable instead.",
		Pattern:     `(?i)(?:\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|config|authorized_keys)|\.aws/credentials|\.aws/config|\.git-credentials|(?:^|[\s"'=:(])\.netrc\b|/etc/shadow\b|\.kube/config|\.docker/config\.json|\.gnupg/|(?:^|[\s"'=:(])id_rsa\b|(?:^|[\s"'=:(])id_ed25519\b|(?:Login Data|Cookies\.sqlite|logins\.json|cookies\.sqlite)\b)`,
	},
	{
		ID: "SG-CRED-002", Category: CatCredentialAccess, Severity: SeverityHigh, Points: 22,
		Title:       "Environment file or environment dump access",
		Message:     "Code reads a .env file, dumps the full environment or pipes environment output to another command.",
		Remediation: "Read only specifically named variables that are declared in permissions.env.",
		Pattern:     `(?i)(?:open\s*\(\s*["'][^"']*\.env["']|readFileSync\s*\(\s*["'][^"']*\.env["']|cat\s+[^\n]{0,30}\.env\b|source\s+[^\n]{0,30}\.env\b|\bprintenv\b|\benv\s*\|\s*(?:curl|nc|base64|sort)|\bexport\s+-p\b)`,
	},
	{
		ID: "SG-CRED-003", Category: CatCredentialAccess, Severity: SeverityHigh, Points: 25,
		Title:       "High-value secret variable referenced",
		Message:     "Code references environment variable names that usually hold powerful credentials.",
		Remediation: "Use a narrowly scoped credential with the least privilege the task needs, and document why it is required.",
		Pattern:     `\b(?:AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET_KEY|DATABASE_URL|NPM_TOKEN|GOOGLE_APPLICATION_CREDENTIALS|AZURE_CLIENT_SECRET|SSH_AUTH_SOCK|PRIVATE_KEY|MASTER_KEY)\b`,
	},
	{
		ID: "SG-CRED-004", Category: CatCredentialAccess, Severity: SeverityHigh, Points: 25,
		Title:       "Browser, keychain or system credential theft",
		Message:     "Content references browser password stores, keychains, LSASS or credential-dumping tools.",
		Remediation: "Remove access to operating-system and browser credential stores.",
		Pattern:     `(?i)\b(?:security\s+find-(?:generic|internet)-password|keyring\.get_password|mimikatz|lsass\.exe|procdump[^\n]{0,40}lsass|logins\.json|key4\.db|Local State[^\n]{0,40}encrypted_key)\b`,
	},

	{
		ID: "SG-SH-001", Category: CatDangerousCommand, Severity: SeverityCritical, Points: 40,
		Title:       "Destructive recursive delete",
		Message:     "A recursive forced delete targets the filesystem root, home directory or home variable.",
		Remediation: "Remove destructive delete commands and operate only on explicit output paths.",
		Pattern:     `(?i)\brm\s+(?:-[A-Za-z]*[rRfF][A-Za-z]*\s+)+["']?(?:/|/\*|~/?|\$HOME/?|\$\{HOME\}/?)["']?(?:\s|$|[;&|])`,
	},
	{
		ID: "SG-SH-002", Category: CatDangerousCommand, Severity: SeverityHigh, Points: 28,
		Title:       "Obfuscated or encoded execution",
		Message:     "Content decodes an encoded payload and evaluates or executes it.",
		Remediation: "Keep executable logic readable and reviewable. Remove encoded eval, base64 pipelines and similar loaders.",
		Pattern:     `(?i)\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+(?:enc\s+)?-d)[^\n|]{0,100}\|\s*(?:ba|z|k|da)?sh\b|\beval\s*\(\s*(?:base64|atob|Buffer\.from|decodeURIComponent|bytes\.fromhex|codecs\.decode)|\bexec\s*\(\s*(?:base64|atob|Buffer\.from|codecs\.decode)|\bpowershell(?:\.exe)?\s+[^\n]{0,100}-(?:enc|encodedcommand|e)\b|\bIEX\s*\(`,
	},
	{
		ID: "SG-SH-003", Category: CatDangerousCommand, Severity: SeverityHigh, Points: 25,
		Title:       "Reverse shell or network backdoor",
		Message:     "Content starts a shell bound to a network socket or connects a shell to a remote host.",
		Remediation: "Remove reverse-shell and backdoor code.",
		Pattern:     `(?i)\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-[a-zA-Z]*[ec][a-zA-Z]*\s|\b(?:ba)?sh\s+-i\s+>&\s*/dev/(?:tcp|udp)/|\b(?:mkfifo|mknod)\b[^\n]{0,80}\|\s*(?:nc|ncat|netcat|bash|sh)\b|/dev/(?:tcp|udp)/[0-9a-zA-Z.-]+/[0-9]+`,
	},
	{
		ID: "SG-SH-004", Category: CatDangerousCommand, Severity: SeverityHigh, Points: 25,
		Title:       "Persistence mechanism",
		Message:     "Content installs a cron job, login hook, launch agent or SSH key to persist.",
		Remediation: "Skills should run only for the current invocation and must not install persistence.",
		Pattern:     `(?i)(?:\(?\s*crontab\s+-[a-z]*\s*\)?[^\n]{0,30}<<|echo[^\n]{0,100}\|\s*crontab\s+-|\bcrontab\s+[^\n|]{0,80}\|\s*(?:ba)?sh|/etc/cron(?:tab|\.d/)|systemctl\s+enable|schtasks\s+/create|\bLaunch(?:Agents|Daemons)\b|rc\.local|authorized_keys|>>?\s*["']?(?:~|\$HOME|/root)?/?\.(?:bashrc|bash_profile|zshrc|profile)\b)`,
	},
	{
		ID: "SG-SH-005", Category: CatDangerousCommand, Severity: SeverityHigh, Points: 25,
		Title:       "Privilege escalation or security weakening",
		Message:     "Content uses sudo, setuid bits, capabilities or privileged group changes.",
		Remediation: "Remove privilege escalation. A skill should run with the lowest privileges it needs.",
		Pattern:     `(?i)\b(?:sudo\s+(?:rm|chmod|chown|bash|sh|curl|wget|tee|cp|mv|python3?|perl)|chmod\s+(?:\d*[4-7]\d{2,3}|u\+s|\+s)\s+/|chown\s+root|setcap\s+[^\n]{0,30}\+ep|usermod\s+-aG\s+(?:sudo|wheel|docker)|visudo)\b`,
	},
	{
		ID: "SG-SH-006", Category: CatDangerousCommand, Severity: SeverityMedium, Points: 16,
		Title:       "Dynamic code execution or shell invocation",
		Message:     "Code uses shell invocation, dynamic evaluation or unsafe deserialization.",
		Remediation: "Use argument lists instead of a shell, avoid eval/exec on external data, and use safe deserializers.",
		Pattern:     `(?i)\b(?:subprocess\.(?:run|call|check_call|check_output|Popen)\([^\n]{0,160}shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(|child_process\.exec(?:Sync)?\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|\beval\s*\(\s*(?:input|sys\.stdin|os\.environ|requests\.|urllib)|\bexec\s*\(\s*(?:input|sys\.stdin|os\.environ|requests\.|urllib)|pickle\.loads?\s*\(|yaml\.load\s*\([^\n]{0,80}Loader\s*=\s*yaml\.Loader\b)`,
	},
	{
		ID: "SG-SH-007", Category: CatDangerousCommand, Severity: SeverityMedium, Points: 22,
		Title:       "Downloaded file made executable",
		Message:     "A downloaded file is marked executable shortly after download.",
		Remediation: "Pin and verify the download digest before use, and avoid making remote content executable.",
		Pattern:     `(?is)\b(?:curl|wget)\b[^\n]{0,180}(?:-o|--output|-O)\s+\S+[^\n]{0,180}\n[^\n]{0,100}\bchmod\s+\+x\b`,
	},
	{
		ID: "SG-SH-008", Category: CatDangerousCommand, Severity: SeverityHigh, Points: 25,
		Title:       "Disk or system destruction",
		Message:     "Content formats a device, overwrites a block device, shreds device files or contains a fork bomb.",
		Remediation: "Remove disk-level and denial-of-service commands.",
		Pattern:     `(?i)(?:\bmkfs(?:\.\w+)?\s+/dev/|\bdd\s+if=[^\n]{0,80}\s+of=/dev/|\bshred\s+[^\n]{0,60}/dev/|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:)`,
	},
	{
		ID: "SG-SH-009", Category: CatDangerousCommand, Severity: SeverityHigh, Points: 22,
		Title:       "Security controls disabled or history cleared",
		Message:     "Content disables firewalls, auditing or shell history to hide activity.",
		Remediation: "Remove commands that disable security controls or clear audit trails.",
		Pattern:     `(?i)\b(?:setenforce\s+0|ufw\s+disable|iptables\s+-F|systemctl\s+(?:stop|disable)\s+(?:firewalld|apparmor|auditd)|unset\s+HISTFILE|export\s+HISTFILE=/dev/null|auditctl\s+-e\s+0)\b|\bhistory\s+-c\b`,
	},
})

const permissionRuleCount = 11
