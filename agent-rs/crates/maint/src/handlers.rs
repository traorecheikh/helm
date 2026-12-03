//! Route handlers of the maint module. Every POST/PUT here is an `extra_routes` route: the body is parsed leniently
//! (valid JSON that is not an object counts as `{}`; invalid JSON is a 400 even for a member phone, as in Python).
//! `GET /updates` and `GET /vulns` answer free-form documents (the Python dicts, with any key an older agent wrote);
//! their schemas are `dto::Updates` and `dto::Vulns`.

use crate::dto;
use crate::util::py_str;
use helm_core::prelude::*;
use http::StatusCode;

/// `GET /updates`: `{**cached("updates_center", 600), **reboot_status()}` (any phone).
#[utoipa::path(get, path = "/updates", tag = "maint", security(("helm" = [])),
    responses((status = 200, body = dto::Updates), (status = 401, body = ErrorBody)))]
pub async fn updates(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Map<String, Value>>> {
    let center = crate::apt::center_cached(&s).await?;
    let mut out = crate::apt::center_value(&center);
    out.extend(crate::reboot::reboot_status(&s).await?);
    Ok(Reply(out))
}

/// `POST /updates/install` (owner, 202). 400 `A deployment or update is running, try again after it finishes`,
/// `Updates are already running`. Audits `updates_install`.
#[utoipa::path(post, path = "/updates/install", tag = "maint", security(("helm" = [])),
    responses((status = 202, body = dto::Started), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn updates_install(State(s): State<AppState>, device: Device, LenientJson(_b): LenientJson) -> ApiResult<Reply<dto::Started>> {
    device.require_owner()?;
    crate::apt::updates_install(&s, None).await?;
    s.audit(device.name(), "updates_install", "", &device.ip).await?;
    Ok(Reply::status(dto::Started { started: true }, StatusCode::ACCEPTED))
}

/// `PUT /updates/settings` (owner). 400 `Send autoReboot as true or false`. Audits `auto_reboot` `True`/`False`.
#[utoipa::path(put, path = "/updates/settings", tag = "maint", security(("helm" = [])), request_body = dto::AutoRebootBody,
    responses((status = 200, body = dto::AutoRebootBody), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn updates_settings(
    State(s): State<AppState>,
    device: Device,
    LenientJson(b): LenientJson,
) -> ApiResult<Reply<dto::AutoRebootBody>> {
    device.require_owner()?;
    let Some(Value::Bool(enabled)) = b.get("autoReboot") else {
        return Err(ApiError::bad("Send autoReboot as true or false"));
    };
    crate::reboot::set_auto_reboot(&s, *enabled).await?;
    s.audit(device.name(), "auto_reboot", if *enabled { "True" } else { "False" }, &device.ip).await?;
    Ok(Reply(dto::AutoRebootBody { auto_reboot: *enabled }))
}

/// `POST /reboot/schedule` (owner). 400 `Choose a reboot time between 1 minute and 48 hours from now` (reboot
/// required) or `... 30 days from now`, `The reboot could not be scheduled: <systemd-run error>`. Audits
/// `reboot_schedule` with the unix time.
#[utoipa::path(post, path = "/reboot/schedule", tag = "maint", security(("helm" = [])), request_body = dto::ScheduleBody,
    responses((status = 200, body = dto::Scheduled), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn reboot_schedule(State(s): State<AppState>, device: Device, LenientJson(b): LenientJson) -> ApiResult<Reply<dto::Scheduled>> {
    device.require_owner()?;
    let at = crate::reboot::reboot_schedule(&s, b.get("at")).await?;
    s.audit(device.name(), "reboot_schedule", at, &device.ip).await?;
    Ok(Reply(dto::Scheduled { scheduled_reboot: Some(at) }))
}

/// `POST /reboot/cancel` (owner). 400 `No reboot is scheduled`, `This reboot is overdue. Send confirm postpone to
/// cancel it`, `This overdue reboot was already postponed once`. Publishes `reboot_cancelled`, audits `reboot_cancel`
/// with `confirm`.
#[utoipa::path(post, path = "/reboot/cancel", tag = "maint", security(("helm" = [])), request_body = dto::CancelBody,
    responses((status = 200, body = dto::Scheduled), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn reboot_cancel(State(s): State<AppState>, device: Device, LenientJson(b): LenientJson) -> ApiResult<Reply<dto::Scheduled>> {
    device.require_owner()?;
    crate::reboot::reboot_cancel(&s, b.get("confirm")).await?;
    s.audit(device.name(), "reboot_cancel", b.get("confirm").map(py_str).unwrap_or_default(), &device.ip).await?;
    Ok(Reply(dto::Scheduled { scheduled_reboot: None }))
}

/// `GET /vulns` (any phone): the last report plus `installed`, `running`, `autofixOff`, `autofix`.
#[utoipa::path(get, path = "/vulns", tag = "maint", security(("helm" = [])),
    responses((status = 200, body = dto::Vulns), (status = 401, body = ErrorBody)))]
pub async fn vulns(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<Map<String, Value>>> {
    let st = s.clone();
    let view = tokio::task::spawn_blocking(move || crate::vulns::vulns_view(&st)).await.map_err(ApiError::internal)?;
    Ok(Reply(view))
}

/// `POST /vulns/run` (owner, 202). 400 `Trivy is not installed on the server`, `A scan is already running`,
/// `A scan ran less than 10 minutes ago, try again later`, `A deployment or update is running, try again after it
/// finishes`. Audits `vuln_scan_start`.
#[utoipa::path(post, path = "/vulns/run", tag = "maint", security(("helm" = [])),
    responses((status = 202, body = dto::Started), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn vulns_run(State(s): State<AppState>, device: Device, LenientJson(_b): LenientJson) -> ApiResult<Reply<dto::Started>> {
    device.require_owner()?;
    crate::vulns::audit_start(&s).await?;
    s.audit(device.name(), "vuln_scan_start", "", &device.ip).await?;
    Ok(Reply::status(dto::Started { started: true }, StatusCode::ACCEPTED))
}

/// `POST /vulns/redeploy` (owner, 202). 400 `Send the image target to redeploy`, `A deployment or update is
/// running, try again after it finishes`, `No owning service found, cannot redeploy`, `Only applications and compose
/// services can be redeployed`, `The platform refused the redeploy`. Audits `vuln_redeploy` `<key> <target[:200]>`.
#[utoipa::path(post, path = "/vulns/redeploy", tag = "maint", security(("helm" = [])), request_body = dto::RedeployBody,
    responses((status = 202, body = dto::Redeployed), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn vulns_redeploy(State(s): State<AppState>, device: Device, LenientJson(b): LenientJson) -> ApiResult<Reply<dto::Redeployed>> {
    device.require_owner()?;
    let svc = crate::vulns::vuln_redeploy(&s, b.get("target")).await?;
    let target = b.get("target").and_then(Value::as_str).unwrap_or_default();
    s.audit(device.name(), "vuln_redeploy", format!("{} {}", crate::vulns::svc_key(&svc), crate::util::cut(target, 200)), &device.ip)
        .await?;
    Ok(Reply::status(
        dto::Redeployed {
            requested: true,
            service: svc,
            message: "Redeploy requested, check afterwards that the CVE count went down".into(),
            message_fr: "Redéploiement demandé, vérifie après coup que les CVE ont baissé".into(),
        },
        StatusCode::ACCEPTED,
    ))
}

/// `POST /vulns/fix-host` (owner, 202). 400 `Nothing to fix` plus the `updates_install` errors. Audits
/// `vuln_fix_host` with the package list (200 chars).
#[utoipa::path(post, path = "/vulns/fix-host", tag = "maint", security(("helm" = [])),
    responses((status = 202, body = dto::HostFix), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn vulns_fix_host(State(s): State<AppState>, device: Device, LenientJson(_b): LenientJson) -> ApiResult<Reply<dto::HostFix>> {
    device.require_owner()?;
    let packages = crate::apt::vuln_fix_host(&s).await?;
    s.audit(device.name(), "vuln_fix_host", crate::util::cut(&packages.join(" "), 200), &device.ip).await?;
    Ok(Reply::status(
        dto::HostFix {
            started: true,
            packages,
            message: "Update of these packages requested, check afterwards that the CVE count went down".into(),
            message_fr: "Mise à jour de ces paquets demandée, vérifie après coup que les CVE ont baissé".into(),
        },
        StatusCode::ACCEPTED,
    ))
}

/// `PUT /vulns/autofix` (owner). 400 `Only applications and compose services can be fixed automatically`,
/// `Bad service id`, `Send enabled and allowStateful as true or false`, `Unknown service`, `Databases are never fixed
/// automatically`. Audits `autofix_settings` `<key> enabled=<True|False> allowStateful=<True|False>`.
#[utoipa::path(put, path = "/vulns/autofix", tag = "maint", security(("helm" = [])), request_body = dto::AutofixBody,
    responses((status = 200, body = dto::Autofix), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn vulns_autofix(State(s): State<AppState>, device: Device, LenientJson(b): LenientJson) -> ApiResult<Reply<Map<String, Value>>> {
    device.require_owner()?;
    Ok(Reply(crate::vulns::autofix_settings(&s, &b, device.name(), &device.ip).await?))
}
