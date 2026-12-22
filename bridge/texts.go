package bridge

import "strings"

// Languages are the UI languages Gunter ships texts for.
var Languages = []string{"en", "pt-BR", "es", "fr"}

var texts = map[string]map[string]string{
	"en": {
		"tab.title":            "Gunter",
		"tab.tagline":          "Gunter checks every tool before it gets in, and every app before it ships.",
		"toggle.label":         "Route session MCP servers through Gunter",
		"toggle.off":           "Off: MCP servers are used as before.",
		"toggle.on":            "On: every MCP call goes through Gunter.",
		"status.ok":            "Gunter is running.",
		"status.down":          "Gunter is not reachable. MCP calls of sessions are denied until it is back.",
		"status.policy_error":  "Gunter cannot read its policy. Every call is denied.",
		"status.killed":        "Kill switch is on. All MCP traffic is blocked.",
		"kill.button":          "Block all MCP traffic",
		"kill.server":          "Block this server",
		"unkill.button":        "Allow MCP traffic again",
		"approval.call.title":  "A session wants to use a tool",
		"approval.other.title": "An MCP server asks for your input",
		"approval.body":        "Server {server}, tool {tool}. This answer covers this call only.",
		"approval.untrusted":   "Arguments (from the session, untrusted):",
		"approval.approve":     "Allow once",
		"approval.deny":        "Deny",
		"approval.timeout":     "No answer in time: denied.",
		"tool.changed":         "Tool definition changed: {server}/{tool} is suspended until you review it.",
		"tool.held":            "Suspicious tool held for review: {server}/{tool}.",
		"tool.review":          "Review",
		"tool.approve":         "Approve this definition",
		"tool.reject":          "Keep it blocked",
		"servers.title":        "Guarded MCP servers",
		"log.title":            "Recent decisions",
		"pending.title":        "Waiting for you",
		"install.verifying":    "Checking the Gunter release (SHA-256)...",
		"install.bad_checksum": "The Gunter download does not match its checksum. It was not installed.",
		"install.done":         "Gunter {version} installed.",
		"fix.session.title":    "Gunter fix: {title}",
		"fix.ready":            "Fix ready and tested again. Review the change before merging.",
		"fix.needs_help":       "Gunter could not confirm a fix after {n} attempts. It needs your help.",
	},
	"pt-BR": {
		"tab.title":            "Gunter",
		"tab.tagline":          "O Gunter confere cada ferramenta antes de ela entrar, e cada app antes de ir ao ar.",
		"toggle.label":         "Passar os servidores MCP das sessões pelo Gunter",
		"toggle.off":           "Desligado: os servidores MCP funcionam como antes.",
		"toggle.on":            "Ligado: toda chamada MCP passa pelo Gunter.",
		"status.ok":            "O Gunter está rodando.",
		"status.down":          "Não foi possível falar com o Gunter. As chamadas MCP das sessões ficam negadas até ele voltar.",
		"status.policy_error":  "O Gunter não consegue ler a política. Toda chamada é negada.",
		"status.killed":        "O kill switch está ligado. Todo tráfego MCP está bloqueado.",
		"kill.button":          "Bloquear todo o tráfego MCP",
		"kill.server":          "Bloquear este servidor",
		"unkill.button":        "Liberar o tráfego MCP de novo",
		"approval.call.title":  "Uma sessão quer usar uma ferramenta",
		"approval.other.title": "Um servidor MCP pede uma resposta sua",
		"approval.body":        "Servidor {server}, ferramenta {tool}. Esta resposta vale só para esta chamada.",
		"approval.untrusted":   "Argumentos (vindos da sessão, não confiáveis):",
		"approval.approve":     "Permitir uma vez",
		"approval.deny":        "Negar",
		"approval.timeout":     "Sem resposta a tempo: negado.",
		"tool.changed":         "A definição da ferramenta mudou: {server}/{tool} está suspensa até você revisar.",
		"tool.held":            "Ferramenta suspeita retida para revisão: {server}/{tool}.",
		"tool.review":          "Revisar",
		"tool.approve":         "Aprovar esta definição",
		"tool.reject":          "Manter bloqueada",
		"servers.title":        "Servidores MCP protegidos",
		"log.title":            "Decisões recentes",
		"pending.title":        "Esperando por você",
		"install.verifying":    "Conferindo a versão do Gunter (SHA-256)...",
		"install.bad_checksum": "O download do Gunter não bate com o checksum. Ele não foi instalado.",
		"install.done":         "Gunter {version} instalado.",
		"fix.session.title":    "Conserto do Gunter: {title}",
		"fix.ready":            "Conserto pronto e testado de novo. Revise a mudança antes do merge.",
		"fix.needs_help":       "O Gunter não confirmou o conserto depois de {n} tentativas. Ele precisa da sua ajuda.",
	},
	"es": {
		"tab.title":            "Gunter",
		"tab.tagline":          "Gunter revisa cada herramienta antes de que entre, y cada app antes de publicarse.",
		"toggle.label":         "Pasar los servidores MCP de las sesiones por Gunter",
		"toggle.off":           "Apagado: los servidores MCP funcionan como antes.",
		"toggle.on":            "Encendido: cada llamada MCP pasa por Gunter.",
		"status.ok":            "Gunter está funcionando.",
		"status.down":          "No se puede contactar con Gunter. Las llamadas MCP de las sesiones se deniegan hasta que vuelva.",
		"status.policy_error":  "Gunter no puede leer su política. Se deniegan todas las llamadas.",
		"status.killed":        "El kill switch está activado. Todo el tráfico MCP está bloqueado.",
		"kill.button":          "Bloquear todo el tráfico MCP",
		"kill.server":          "Bloquear este servidor",
		"unkill.button":        "Permitir de nuevo el tráfico MCP",
		"approval.call.title":  "Una sesión quiere usar una herramienta",
		"approval.other.title": "Un servidor MCP te pide una respuesta",
		"approval.body":        "Servidor {server}, herramienta {tool}. Esta respuesta vale solo para esta llamada.",
		"approval.untrusted":   "Argumentos (de la sesión, no confiables):",
		"approval.approve":     "Permitir una vez",
		"approval.deny":        "Denegar",
		"approval.timeout":     "Sin respuesta a tiempo: denegado.",
		"tool.changed":         "La definición de la herramienta cambió: {server}/{tool} queda suspendida hasta que la revises.",
		"tool.held":            "Herramienta sospechosa retenida para revisión: {server}/{tool}.",
		"tool.review":          "Revisar",
		"tool.approve":         "Aprobar esta definición",
		"tool.reject":          "Mantenerla bloqueada",
		"servers.title":        "Servidores MCP protegidos",
		"log.title":            "Decisiones recientes",
		"pending.title":        "Esperando tu respuesta",
		"install.verifying":    "Comprobando la versión de Gunter (SHA-256)...",
		"install.bad_checksum": "La descarga de Gunter no coincide con su checksum. No se instaló.",
		"install.done":         "Gunter {version} instalado.",
		"fix.session.title":    "Arreglo de Gunter: {title}",
		"fix.ready":            "Arreglo listo y probado de nuevo. Revisa el cambio antes del merge.",
		"fix.needs_help":       "Gunter no pudo confirmar un arreglo tras {n} intentos. Necesita tu ayuda.",
	},
	"fr": {
		"tab.title":            "Gunter",
		"tab.tagline":          "Gunter vérifie chaque outil avant qu'il n'entre, et chaque app avant sa mise en ligne.",
		"toggle.label":         "Faire passer les serveurs MCP des sessions par Gunter",
		"toggle.off":           "Désactivé : les serveurs MCP fonctionnent comme avant.",
		"toggle.on":            "Activé : chaque appel MCP passe par Gunter.",
		"status.ok":            "Gunter fonctionne.",
		"status.down":          "Gunter est injoignable. Les appels MCP des sessions sont refusés jusqu'à son retour.",
		"status.policy_error":  "Gunter ne peut pas lire sa politique. Tous les appels sont refusés.",
		"status.killed":        "Le kill switch est activé. Tout le trafic MCP est bloqué.",
		"kill.button":          "Bloquer tout le trafic MCP",
		"kill.server":          "Bloquer ce serveur",
		"unkill.button":        "Autoriser de nouveau le trafic MCP",
		"approval.call.title":  "Une session veut utiliser un outil",
		"approval.other.title": "Un serveur MCP vous demande une réponse",
		"approval.body":        "Serveur {server}, outil {tool}. Cette réponse ne vaut que pour cet appel.",
		"approval.untrusted":   "Arguments (venant de la session, non fiables) :",
		"approval.approve":     "Autoriser une fois",
		"approval.deny":        "Refuser",
		"approval.timeout":     "Pas de réponse à temps : refusé.",
		"tool.changed":         "La définition de l'outil a changé : {server}/{tool} est suspendu jusqu'à votre vérification.",
		"tool.held":            "Outil suspect retenu pour vérification : {server}/{tool}.",
		"tool.review":          "Vérifier",
		"tool.approve":         "Approuver cette définition",
		"tool.reject":          "Le garder bloqué",
		"servers.title":        "Serveurs MCP protégés",
		"log.title":            "Décisions récentes",
		"pending.title":        "En attente de votre réponse",
		"install.verifying":    "Vérification de la version de Gunter (SHA-256)...",
		"install.bad_checksum": "Le téléchargement de Gunter ne correspond pas à sa somme de contrôle. Il n'a pas été installé.",
		"install.done":         "Gunter {version} installé.",
		"fix.session.title":    "Correctif Gunter : {title}",
		"fix.ready":            "Correctif prêt et testé de nouveau. Vérifiez le changement avant le merge.",
		"fix.needs_help":       "Gunter n'a pas pu confirmer un correctif après {n} tentatives. Il a besoin de votre aide.",
	},
}

// Texts returns the UI texts for lang. Unknown languages fall back to the
// base language ("pt" → "pt-BR") and then to English.
func Texts(lang string) map[string]string {
	if t, ok := texts[lang]; ok {
		return t
	}
	base, _, _ := strings.Cut(lang, "-")
	for _, l := range Languages {
		if strings.EqualFold(l, lang) || strings.EqualFold(strings.SplitN(l, "-", 2)[0], base) {
			return texts[l]
		}
	}
	return texts["en"]
}

// Format replaces {name} placeholders.
func Format(s string, vars map[string]string) string {
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return s
}
