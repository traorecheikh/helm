//! French messages. Error replies are translated by the reply layer when the request carries
//! `Accept-Language: fr...` (lower-cased prefix match), except the exact word `revoked` which the app matches to
//! unpair itself. Events carry both languages: `title`/`message` plus `titleFr`/`messageFr` (see [`fr`]).

use serde_json::{Map, Value, json};

/// Exact English message -> French message (Python `FR_ERRORS`, same entries).
pub const FR_ERRORS: &[(&str, &str)] = &[
    ("Updates are already running", "Les mises à jour sont déjà en cours"),
    (
        "Choose a reboot time between 1 minute and 48 hours from now",
        "Choisissez une heure de redémarrage entre 1 minute et 48 heures à partir de maintenant",
    ),
    ("This reboot is overdue. Send confirm postpone to cancel it", "Ce redémarrage est en retard. Envoyez confirm postpone pour l’annuler"),
    ("This overdue reboot was already postponed once", "Ce redémarrage en retard a déjà été reporté une fois"),
    (
        "Choose a reboot time between 1 minute and 30 days from now",
        "Choisissez une heure de redémarrage entre 1 minute et 30 jours à partir de maintenant",
    ),
    ("Unknown version", "Version inconnue"),
    ("Send autoReboot as true or false", "Envoyez autoReboot à true ou false"),
    ("Send enabled as true or false", "Envoyez enabled à true ou false"),
    ("Choose 24h or permanent", "Choisissez 24h ou permanent"),
    (
        "This IP is on the same network as one of your devices. Confirm on the IP screen to ban it anyway.",
        "Cette IP est sur le même réseau qu’un de vos appareils. Confirmez sur l’écran de l’IP pour la bannir quand même.",
    ),
    ("A permanent ban needs a confirmation on the IP screen", "Un bannissement définitif doit être confirmé sur l’écran de l’IP"),
    (
        "This IP is protected (yours, an always-allowed country, Cloudflare, private or allowed) and cannot be banned",
        "Cette IP est protégée (la vôtre, un pays toujours autorisé, Cloudflare, privée ou autorisée) et ne peut pas être bannie",
    ),
    ("Permanent bans need bantime = -1 in the recidive jail", "Un bannissement définitif demande bantime = -1 dans la prison recidive"),
    ("This Coolify action is not allowed from the app", "Cette action Coolify n’est pas autorisée depuis l’app"),
    ("The firewall did not take the change, check the agent log", "Le pare-feu n’a pas pris le changement, regardez le journal de l’agent"),
    (
        "The country IP lists are not downloaded yet, nothing was blocked. Try again in a few minutes.",
        "Les listes d’IP par pays ne sont pas encore téléchargées, rien n’a été bloqué. Réessayez dans quelques minutes.",
    ),
    ("Bad version", "Version invalide"),
    ("Choose what to clean", "Choisissez quoi nettoyer"),
    ("Unknown service kind", "Type de service inconnu"),
    ("Bad service id", "Identifiant de service invalide"),
    ("Bad host name", "Nom d’hôte invalide"),
    ("Notes are limited to 500 characters", "Les notes sont limitées à 500 caractères"),
    ("Burst must be a number from 3 to 1000, enabled true or false", "Le seuil doit être un nombre de 3 à 1000, et enabled vrai ou faux"),
    ("Install dig or host on the server to check DNS", "Installez dig ou host sur le serveur pour vérifier le DNS"),
    ("Bad hook secret", "Secret du webhook incorrect"),
    ("Forbidden", "Interdit"),
    ("No owner yet. Use the pairing code from the server.", "Pas encore de propriétaire. Utilisez le code d’appairage du serveur."),
    ("Not allowed", "Non autorisé"),
    ("Not found", "Introuvable"),
    ("Only the owner phone can do this", "Seul le téléphone propriétaire peut faire ça"),
    ("That request expired or was already handled", "Cette demande a expiré ou a déjà été traitée"),
    ("The agent hit an internal error, it was logged", "L’agent a rencontré une erreur interne, elle a été enregistrée"),
    ("This Dokploy action is not allowed from the app", "Cette action Dokploy n’est pas autorisée depuis l’app"),
    ("This phone is already paired", "Ce téléphone est déjà appairé"),
    (
        "This server already has an owner. Ask them to approve this phone.",
        "Ce serveur a déjà un propriétaire. Demandez-lui d’approuver ce téléphone.",
    ),
    ("Too many live connections", "Trop de connexions en direct"),
    ("Too many pairing attempts, wait a minute", "Trop de tentatives d’appairage, attendez une minute"),
    ("Too many phones waiting for approval", "Trop de téléphones en attente d’approbation"),
    ("Too many requests, slow down", "Trop de requêtes, ralentissez"),
    ("Unknown request", "Demande inconnue"),
    ("Wrong pairing code", "Code d’appairage incorrect"),
    ("You cannot revoke this phone from itself", "Vous ne pouvez pas retirer ce téléphone depuis lui-même"),
    ("Give the phone a name", "Donnez un nom au téléphone"),
    ("That phone is not paired", "Ce téléphone n'est pas appairé"),
    ("The first owner cannot be removed or demoted", "Le premier propriétaire ne peut pas être retiré ni rétrogradé"),
    ("You cannot change your own rights", "Vous ne pouvez pas changer vos propres droits"),
    ("missing signature", "signature manquante"),
    ("clock skew, check the phone's time", "l’heure du téléphone est décalée, vérifiez-la"),
    ("unknown device", "appareil inconnu"),
    ("bad signature", "signature invalide"),
    ("replayed request", "requête rejouée"),
    ("Bad container name", "Nom de conteneur invalide"),
    ("Unknown deployment log", "Log de déploiement inconnu"),
    ("Chunked bodies are not accepted", "Les corps fragmentés ne sont pas acceptés"),
    ("Body too large", "Requête trop volumineuse"),
    ("That container is not a Postgres database", "Ce conteneur n’est pas une base Postgres"),
    (
        "Dokploy's own database holds its secrets and is not available from the app",
        "La base de Dokploy contient ses secrets, elle n’est pas accessible depuis l’app",
    ),
    ("Unknown database", "Base de données inconnue"),
    ("Write one query, under 4000 characters", "Écrivez une seule requête, de moins de 4000 caractères"),
    (
        "Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES",
        "Une seule requête en lecture seule : SELECT, WITH, SHOW, EXPLAIN, TABLE ou VALUES",
    ),
    ("Choose between 0 and 720 minutes", "Choisissez entre 0 et 720 minutes"),
    ("Unknown country or continent", "Pays ou continent inconnu"),
    ("Only P-256 device keys are accepted", "Seules les clés d’appareil P-256 sont acceptées"),
    ("The query failed", "La requête a échoué"),
    ("That is not a valid IP address", "Ce n’est pas une adresse IP valide"),
    ("Busy, try again", "Occupé, réessayez"),
    ("Trivy is not installed on the server", "Trivy n’est pas installé sur le serveur"),
    ("A scan is already running", "Une analyse est déjà en cours"),
    ("A scan ran less than 10 minutes ago, try again later", "Une analyse a eu lieu il y a moins de 10 minutes, réessayez plus tard"),
    ("A deployment or update is running, try again after it finishes", "Un déploiement ou une mise à jour est en cours, réessayez après"),
    (
        "Only applications and compose services can be fixed automatically",
        "Seules les applications et les services compose peuvent être corrigés automatiquement",
    ),
    ("Send enabled and allowStateful as true or false", "Envoyez enabled et allowStateful à true ou false"),
    ("Unknown service", "Service inconnu"),
    ("Databases are never fixed automatically", "Les bases de données ne sont jamais corrigées automatiquement"),
    ("Send the image target to redeploy", "Envoyez la cible d’image à redéployer"),
    ("No owning service found, cannot redeploy", "Aucun service propriétaire trouvé, impossible de redéployer"),
    ("Only applications and compose services can be redeployed", "Seules les applications et les services compose peuvent être redéployés"),
    ("The platform refused the redeploy", "La plateforme a refusé le redéploiement"),
    ("Nothing to fix", "Rien à corriger"),
];

/// English prefix -> French prefix; the rest of the message is kept (Python `FR_PREFIXES`).
pub const FR_PREFIXES: &[(&str, &str)] = &[
    ("These fields cannot be changed from the app: ", "Ces champs ne peuvent pas être modifiés depuis l’app : "),
    ("Invalid JSON body: ", "Corps JSON invalide : "),
    ("Firewall refused the region rules: ", "Le pare-feu a refusé les règles de région : "),
    ("Firewall refused the lockdown rules: ", "Le pare-feu a refusé les règles de verrouillage : "),
    ("Firewall refused the ban rules: ", "Le pare-feu a refusé les règles de bannissement : "),
    ("Firewall refused the SSH rules: ", "Le pare-feu a refusé les règles SSH : "),
    ("Firewall refused the rules: ", "Le pare-feu a refusé les règles : "),
    ("Always allowed, cannot be blocked: ", "Toujours autorisé, ne peut pas être bloqué : "),
    ("Command failed: ", "La commande a échoué : "),
    ("Could not run: ", "Impossible de lancer : "),
    ("Not applied by the firewall: ", "Le pare-feu n’a pas appliqué le bannissement : "),
    ("Still banned after unban: ", "Toujours banni après le débannissement : "),
    ("The reboot could not be scheduled: ", "Le redémarrage n’a pas pu être programmé : "),
];

/// Python `to_french`: exact table, then prefixes, then the IP parse error, else unchanged.
pub fn to_french(message: &str) -> String {
    if let Some((_, fr)) = FR_ERRORS.iter().find(|(en, _)| *en == message) {
        return (*fr).to_owned();
    }
    for (en, fr) in FR_PREFIXES {
        if let Some(rest) = message.strip_prefix(en) {
            return format!("{fr}{rest}");
        }
    }
    if message.contains("does not appear to be an IPv4 or IPv6 address") {
        return "Ce n’est pas une adresse IP valide".to_owned();
    }
    message.to_owned()
}

/// True when the request asked for French (`Accept-Language` lower-cased starts with `fr`).
pub fn wants_french(accept_language: Option<&str>) -> bool {
    accept_language.is_some_and(|v| v.to_lowercase().starts_with("fr"))
}

/// Python `fr(title, message)`: the French half of an event.
pub fn fr(title: impl Into<String>, message: impl Into<String>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("titleFr".into(), Value::String(title.into()));
    m.insert("messageFr".into(), Value::String(message.into()));
    m
}

/// Python `ev(kind, title, message, title_fr, message_fr, **extra)`: a bilingual event payload.
/// Key order: titleFr, messageFr, kind, title, message, then the extras.
pub fn ev(kind: &str, title: &str, message: &str, title_fr: &str, message_fr: &str, extra: Value) -> Map<String, Value> {
    let mut m = fr(title_fr, message_fr);
    m.insert("kind".into(), json!(kind));
    m.insert("title".into(), json!(title));
    m.insert("message".into(), json!(message));
    if let Value::Object(more) = extra {
        for (k, v) in more {
            m.insert(k, v);
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_messages() {
        assert_eq!(to_french("Only the owner phone can do this"), "Seul le téléphone propriétaire peut faire ça");
        assert_eq!(to_french("Not found"), "Introuvable");
    }

    #[test]
    fn prefixes_keep_the_detail() {
        assert_eq!(to_french("Command failed: nft exploded"), "La commande a échoué : nft exploded");
        assert_eq!(
            to_french("These fields cannot be changed from the app: env"),
            "Ces champs ne peuvent pas être modifiés depuis l’app : env"
        );
    }

    #[test]
    fn ip_parse_errors() {
        assert_eq!(to_french("'x' does not appear to be an IPv4 or IPv6 address"), "Ce n’est pas une adresse IP valide");
    }

    #[test]
    fn unknown_messages_pass_through() {
        assert_eq!(to_french("Something brand new"), "Something brand new");
        assert_eq!(to_french(""), "");
    }

    #[test]
    fn language_detection() {
        assert!(wants_french(Some("fr-FR,fr;q=0.9")));
        assert!(wants_french(Some("FR")));
        assert!(!wants_french(Some("en-US,fr;q=0.5")));
        assert!(!wants_french(None));
    }

    #[test]
    fn event_payload_order() {
        let e = ev("k", "T", "M", "TF", "MF", json!({"count": 3}));
        let keys: Vec<_> = e.keys().cloned().collect();
        assert_eq!(keys, ["titleFr", "messageFr", "kind", "title", "message", "count"]);
    }
}
