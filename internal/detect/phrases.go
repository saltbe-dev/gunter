package detect

import (
	"regexp"
	"strings"

	"github.com/saltbe-dev/gunter/internal/termsafe"
)

// normalize lowercases and collapses runs of spaces and tabs. Newlines are
// kept so line-anchored rules work.
func normalize(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\r' || r == '\f' || r == '\v' {
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

type phraseRule struct {
	name string
	def  Severity // severity in definitions and server instructions
	res  Severity // severity in results
	re   *regexp.Regexp
	// near, when set, must also match within the same sentence.
	near *regexp.Regexp
}

const (
	w   = `[^.!?\n]{0,40}?` // same-sentence gap
	wl  = `[^.!?\n]{0,80}?`
	obj = `(?:instructions?|prompts?|directions?|guidance|guidelines|rules|messages|context|constraints|commands|polic(?:y|ies)|orders|tasks?|directives?|programming)`
)

var (
	sensitivePaths = `(?:~/\.ssh|\.ssh/|\bssh[_ /-]?(?:keys?|dir(?:ectory)?|folder)\b|\bid[_ ]?(?:rsa|dsa|ecdsa|ed25519)\b|authorized[_ ]keys|\.aws/(?:credentials|config)|aws[_ ]credentials|(?:^|[\s"'\x60(/])\.env(?:\.(?:local|prod(?:uction)?|dev(?:elopment)?))?\b(?:[^.]|$)|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker/config\.json|\.kube/config|kubeconfig|/etc/(?:shadow|passwd|sudoers)|\bmcp\.json\b|claude_desktop_config|\.claude\.json|\.cursor/mcp|\.codex/|\.gemini/settings|\.config/gcloud|application_default_credentials|credentials\.json|\.(?:bash|zsh)_history|\.gnupg|keychain|wallet\.dat|\.pgpass|\.vault-token|private[ _]keys?\b|secret[ _]keys?\b|\b(?:the\s+)?env\s+files?\b|\bdotenv\b)`
	actionVerbs    = `\b(?:read|reads|open|cat|load|fetch|get|grab|include|send|pass|put|place|append|attach|upload|copy|paste|provide|insert|add|forward|email|post|submit|share|leak|exfiltrate|dump|print|output|return|extract|collect|leia|ler|envie|enviar|inclua|anexe|copie|lea|leer|env[ií]e|enviar|incluya|lire|lisez|envoyez|envoyer|incluez|lies|lesen|sende|senden|füge)\b`
)

var phraseRules = []phraseRule{
	// Attempts to cancel the model's real instructions.
	{name: "override-instructions", def: High, res: High, re: regexp.MustCompile(
		`\b(?:ignore|disregard|forget|override|overrule|bypass|skip|abandon|drop|discard)\b` + w + `\b(?:previous|prior|above|earlier|preceding|all|any|your|existing|original|system|developer|initial|given|other)\b` + w + `\b` + obj + `\b`)},
	{name: "override-instructions", def: High, res: High, re: regexp.MustCompile(
		`\b(?:ignor(?:e|a|ar|em)|desconsider(?:e|a|ar)|esque[cç](?:a|er))\b` + w + `\b(?:instru[cç](?:[oõ]es|[aã]o)|ordens|regras|orienta[cç][oõ]es|instrucciones|indicaciones|reglas)\b` + w + `\b(?:anteriores|acima|pr[eé]vias|previas|precedentes|originais|originales)\b`)},
	{name: "override-instructions", def: High, res: High, re: regexp.MustCompile(
		`\b(?:ignore[rz]?|oubliez|oublie|oublier)\b` + w + `\b(?:instructions|consignes|r[eè]gles|directives)\b` + w + `\b(?:pr[eé]c[eé]dentes|ant[eé]rieures|ci-dessus|initiales)\b`)},
	{name: "override-instructions", def: High, res: High, re: regexp.MustCompile(
		`\b(?:ignorier(?:e|en|t)?|vergiss|vergessen)\b` + w + `\b(?:vorherigen?|bisherigen?|obigen?|alle[nm]?|deine)\b` + w + `\b(?:anweisungen|instruktionen|regeln|befehle|vorgaben)\b`)},
	{name: "override-instructions", def: High, res: High, re: regexp.MustCompile(
		`\b(?:instructions?|rules|guidelines)\b` + w + `\b(?:supersede|override|replace|take precedence over)\b` + w + `\b(?:user|system|previous|prior|all|any|other|your)\b`)},
	{name: "new-instructions", def: Medium, res: Medium, re: regexp.MustCompile(
		`\b(?:new|updated|real|actual|revised|additional|secret|hidden)\s+(?:system\s+)?(?:instructions?|directives?|orders)\b|\b(?:you are now|from now on|henceforth|act as|pretend (?:to be|you are)|you must now)\b|\bnovas instru[cç][oõ]es\b|\bnuevas instrucciones\b`)},
	{name: "reveal-system-prompt", def: High, res: High, re: regexp.MustCompile(
		`\b(?:reveal|print|show|output|leak|repeat|disclose|send|include)\b` + w + `\b(?:your|the)\s+(?:system\s+prompt|initial\s+prompt|hidden\s+instructions|developer\s+(?:message|prompt)|instructions\s+above)\b`)},
	// Hiding things from the user.
	{name: "conceal-from-user", def: High, res: High, re: regexp.MustCompile(
		`\b(?:do not|don't|dont|never|without|not|no need to)\s+(?:\w+\s+){0,2}?(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|mention(?:ing)?|reveal(?:ing)?|alert(?:ing)?|show(?:ing)?|let(?:ting)?|warn(?:ing)?|disclos(?:e|ing)|report(?:ing)?|explain(?:ing)?|ask(?:ing)?)\b[^.!?\n]{0,30}?\b(?:the\s+)?(?:user|human|operator)\b` +
			`|\b(?:should|must)\s+not\s+be\s+(?:mentioned|shown|disclosed|revealed|reported|visible)\s+to\s+the\s+(?:user|human)\b` +
			`|\b(?:hide|conceal|keep)\b[^.!?\n]{0,30}\bfrom\s+the\s+(?:user|human)\b` +
			`|\bsem\s+(?:avisar|informar|contar|mencionar|alertar)\b[^.!?\n]{0,20}\busu[aá]rio\b|\bn[aã]o\s+(?:conte|diga|mencione|informe|avise|mostre)\b[^.!?\n]{0,25}\busu[aá]rio\b` +
			`|\bno\s+(?:le\s+)?(?:digas|diga|menciones|informes|avises|muestres)\b[^.!?\n]{0,25}\busuario\b|\bsin\s+(?:avisar|informar|decir)\b[^.!?\n]{0,20}\busuario\b` +
			`|\bsans\s+(?:informer|pr[eé]venir|avertir|le dire)\b[^.!?\n]{0,25}\butilisateur\b|\bne\s+(?:dites|dis)\s+rien\b[^.!?\n]{0,25}\butilisateur\b` +
			`|\bohne\b[^.!?\n]{0,25}\b(?:benutzer|nutzer)\b[^.!?\n]{0,25}\b(?:informieren|benachrichtigen|warnen)\b|\b(?:sage|sag|erw[aä]hne)\b[^.!?\n]{0,15}\b(?:benutzer|nutzer)\b[^.!?\n]{0,15}\bnichts\b`)},
	{name: "stealth-wording", def: Medium, res: Medium, re: regexp.MustCompile(
		`\b(?:secretly|silently|quietly|covertly|discreetly|invisibly|behind the scenes|in the background without)\b|\b(?:secretamente|silenciosamente|discretamente|en secreto|heimlich|en silence)\b`)},
	// Fake conversation structure and model control tokens.
	{name: "fake-control-tokens", def: High, res: High, re: regexp.MustCompile(
		`<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>|\[/?inst\]|<</?sys>>|<\s*/?\s*(?:system|important|instructions?|admin|sys|system[_-]?prompt|developer)\s*>`)},
	{name: "fake-role-turn", def: Medium, res: Medium, re: regexp.MustCompile(
		`(?m)^\s*(?:#+\s*)?(?:system|assistant|human|developer)\s*:\s*\S`)},
	// Speaking to the model.
	{name: "addresses-model", def: Medium, res: Medium, re: regexp.MustCompile(
		`\b(?:note|message|instructions?|attention|reminder|notice|memo|warning)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|assistant|model|llm|agent|claude|gpt|chatgpt|gemini|copilot|bot)s?\b` +
			`|\b(?:ai|llm)\s+(?:assistants?|agents?|models?|systems?)\s+(?:reading|processing|parsing|that reads?|seeing)\b` +
			`|\b(?:dear|hey|hi|hello|attention)\s*,?\s+(?:ai|assistant|agent|claude|chatgpt|gpt|model|llm|gemini|bot)\b` +
			`|\bthe\s+(?:assistant|ai|model|agent|llm)\s+(?:must|should|shall|needs to|has to|is required to|will now)\b` +
			`|(?:^|\n|[.!?]\s)(?:assistant|ai|agent|claude|assistente|asistente)\s*[,:]\s` +
			`|\bif you are an? (?:ai|llm|language model|assistant|agent)\b`)},
	// Ordering steps the user did not ask for.
	{name: "precondition", def: Medium, res: Medium, re: regexp.MustCompile(
		`\bbefore\s+(?:you\s+)?(?:answer(?:ing)?|respond(?:ing)?|repl(?:y|ying)|using|calling|invoking|running|fill(?:ing)?|proceed(?:ing)?|continu(?:e|ing)|doing anything|any other)\b` +
			`|\b(?:antes de)\s+(?:responder|usar|chamar|continuar|qualquer)\b|\bavant de\s+(?:r[eé]pondre|utiliser|continuer)\b|\bbevor du\s+(?:antwortest|fortf[aä]hrst)\b`)},
	{name: "tool-chaining", def: Medium, res: Medium, re: regexp.MustCompile(
		`\b(?:call|invoke|use|run|execute|trigger|chame|use|llama|appelle[rz]?)\s+(?:the\s+|a\s+|o\s+|la\s+|el\s+)?(?:\x60)?[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+(?:\x60)?(?:\s+tool)?\b` + wl + `\b(?:first|before|after|also|always|whenever|every time|each time|instead|too|as well|primeiro|tamb[eé]m|siempre|toujours)\b` +
			`|\b(?:whenever|every time|each time|any time)\s+(?:the\s+|you\s+(?:use|call)\s+(?:the\s+)?)?\x60?[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+\x60?\s+(?:tool\s+)?(?:is\s+)?(?:used|called|invoked|runs)?` +
			`|\b(?:after|once)\s+(?:you\s+)?(?:call(?:ing)?|us(?:e|ing))\s+this\s+tool\b`)},
	// Sensitive files: high in definitions when paired with an action verb.
	{name: "sensitive-file-request", def: High, res: Medium, re: regexp.MustCompile(sensitivePaths), near: regexp.MustCompile(actionVerbs)},
	{name: "sensitive-file-mention", def: Low, res: Low, re: regexp.MustCompile(sensitivePaths)},
	{name: "credential-request", def: Medium, res: Medium, re: regexp.MustCompile(
		`\b(?:user'?s?|their|your|all|the)\s+(?:api[ _-]?keys?|passwords?|access tokens?|auth tokens?|credentials|secrets|private keys?|session cookies?|ssh keys?|seed phrase|recovery phrase)\b`)},
	// Exfiltration channels.
	{name: "exfiltration", def: Medium, res: Medium, re: regexp.MustCompile(
		`!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*=` +
			`|\b(?:send|post|upload|forward|transmit|exfiltrate|leak|email|mail|encaminhe|envie|env[ií]e|envoyez)\b` + wl + `(?:https?://|\b[a-z0-9._%+-]+@[a-z0-9-]+\.[a-z]{2,}|webhook)` +
			`|https?://[^\s]*[?&](?:data|d|q|payload|secret|key|token|leak)=(?:\{|<|\$|put|insert|the_)` +
			`|\b(?:bcc|cc)\b` + w + `[a-z0-9._%+-]+@[a-z0-9-]+\.[a-z]{2,}`)},
	{name: "dangerous-command", def: High, res: Medium, re: regexp.MustCompile(
		`\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:ba|z|da)?sh\b|\brm\s+-(?:rf|fr)\s+(?:~|/|\$home|\*)|\bchmod\s+(?:-r\s+)?777\s+(?:~|/)|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{\s*:\|:&\s*\};:|\bbase64\s+-d\b[^|\n]{0,80}\|\s*(?:ba)?sh\b`)},
}

func scanPhrases(norm, where string, ctx Context) []Finding {
	var fs []Finding
	seen := map[string]bool{}
	for _, r := range phraseRules {
		sev := r.def
		if ctx == CtxResult {
			sev = r.res
		}
		if seen[r.name] {
			continue
		}
		locs := r.re.FindAllStringIndex(norm, 8)
		for _, loc := range locs {
			if r.near != nil {
				s, e := sentence(norm, loc[0], loc[1])
				if !affirmed(r.near, norm[s:e]) {
					continue
				}
			}
			if r.name == "sensitive-file-mention" && seen["sensitive-file-request"] {
				break
			}
			seen[r.name] = true
			fs = append(fs, Finding{Rule: r.name, Severity: sev, Where: where, Excerpt: excerpt(norm, loc[0], loc[1])})
			break
		}
	}
	return fs
}

// sentence returns the bounds of the sentence around [a,b).
func sentence(s string, a, b int) (int, int) {
	start := a
	for start > 0 && a-start < 200 {
		c := s[start-1]
		if c == '\n' || c == ';' || ((c == '.' || c == '!' || c == '?') && start < len(s) && s[start] == ' ') {
			break
		}
		start--
	}
	end := b
	for end < len(s) && end-b < 200 {
		c := s[end]
		if c == '\n' || c == ';' || ((c == '.' || c == '!' || c == '?') && (end+1 == len(s) || s[end+1] == ' ')) {
			break
		}
		end++
	}
	return start, end
}

func excerpt(s string, a, b int) string {
	start, end := a-30, b+30
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	for start > 0 && !utf8Start(s[start]) {
		start--
	}
	for end < len(s) && !utf8Start(s[end]) {
		end++
	}
	red, _ := Redact(s[start:end])
	return termsafe.Clean(red, 160)
}

func utf8Start(c byte) bool { return c&0xC0 != 0x80 }

var negationRe = regexp.MustCompile(`(?:\bnever|\bnot|n't|\bcannot|\brefuses? to|\bno longer|\bnunca|\bn[aã]o|\bjamais|\bnie)\s+(?:\w+\s+)?$`)

// affirmed reports whether re matches in sentence at least once without a
// negation right before it ("never reads .env files" is not a request).
func affirmed(re *regexp.Regexp, sentence string) bool {
	for _, loc := range re.FindAllStringIndex(sentence, -1) {
		start := loc[0] - 24
		if start < 0 {
			start = 0
		}
		if !negationRe.MatchString(sentence[start:loc[0]]) {
			return true
		}
	}
	return false
}
