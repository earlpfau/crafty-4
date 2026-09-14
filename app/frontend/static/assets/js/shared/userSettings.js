$(document).on("submit", ".bootbox form", function (e) {
    e.preventDefault();
    $(".bootbox .btn-primary").click();
});

// Escapes a value for safe interpolation into dialog markup.
function escapeHtml(value) {
    return $("<div>").text(value === null || value === undefined ? "" : value).html();
}

// Fetches a user's API keys. Returns null if the list can't be read, which
// is distinct from [] (the user genuinely has none) because revocation now
// depends on this list: a silent empty list would leave tokens alive.
async function fetchApiKeys(userId) {
    try {
        let res = await fetch(`/api/v2/users/${userId}/key`, {
            method: 'GET',
            headers: { 'Accept': 'application/json' },
        });
        let responseData = await res.json();
        if (responseData.status === "ok" && Array.isArray(responseData.data)) {
            return responseData.data;
        }
    } catch (error) {
        console.warn("Unable to load API keys", error);
    }
    return null;
}

// Translations for the API key block. Templates set window.apiKeyTranslations
// before loading this file; the English strings are the fallback.
function apiKeyStrings() {
    let t = window.apiKeyTranslations || {};
    return {
        apiKeys: t.apiKeys || "API Keys",
        keyName: t.keyName || "Name",
        keyActionDelete: t.keyActionDelete || "Delete",
        keyActionRevoke: t.keyActionRevoke || "Revoke",
        keyActionKeep: t.keyActionKeep || "Keep",
        applyToAll: t.applyToAll || "Apply to every key",
        keyActionsHelp: t.keyActionsHelp
            || "Revoke invalidates the key's current tokens; the owner can mint a new "
            + "one with the same permissions. Delete removes the key for good. "
            + "Click a column heading to apply it to every key.",
        fullAccess: t.fullAccess || "Full Access",
        keysDeleted: t.keysDeleted || "Deleted API keys:",
        keysRevoked: t.keysRevoked || "Revoked API keys:",
        keyActionFailed: t.keyActionFailed || "These API keys could not be updated:",
        keyLoadFailed: t.keyLoadFailed
            || "Could not load this user's API keys. Any that exist will keep working "
            + "- check the API Keys tab.",
    };
}

// Builds the API key block shared by the password change and password reset
// dialogs: a key per row, the actions as columns, defaulting to revoke so a
// password change severs existing tokens unless told otherwise.
function buildApiKeysBlock(keys) {
    let t = apiKeyStrings();
    if (keys === null) {
        // Fail loudly: silently showing nothing would imply there is nothing
        // to revoke, when there may well be.
        return `
      <hr>
      <div class="alert alert-warning mt-2" role="alert">
        <i class="ph-fill ph-warning"></i> ${t.keyLoadFailed}
      </div>`;
    }
    if (!keys.length) {
        return "";
    }
    let actions = [
        { value: "delete", label: t.keyActionDelete },
        { value: "revoke", label: t.keyActionRevoke },
        { value: "keep", label: t.keyActionKeep },
    ];
    // Headers double as "apply to every key" buttons
    let headers = actions
        .map(a => `
                <th class="api-key-choice">
                  <button type="button" class="api-key-all" data-action="${a.value}"
                    title="${t.applyToAll}">${a.label}</button>
                </th>`)
        .join("");
    let rows = "";
    for (const key of keys) {
        let id = escapeHtml(key.id);
        let cells = actions.map(a => `
            <td class="api-key-choice">
              <label for="key_action_${id}_${a.value}">
                <input type="radio" class="key-action"
                  name="key_action_${id}" id="key_action_${id}_${a.value}"
                  data-key-id="${id}" value="${a.value}"
                  ${a.value === "revoke" ? "checked" : ""}>
              </label>
            </td>`).join("");
        rows += `
          <tr>
            <td class="api-key-name">
              ${escapeHtml(key.name)}
              ${key.full_access ? '<span class="badge badge-warning">' + escapeHtml(t.fullAccess) + '</span>' : ''}
            </td>${cells}
          </tr>`;
    }
    return `
      <hr>
      <div class="form-group" id="api_keys_group">
        <label>${t.apiKeys}</label>
        <div class="table-responsive">
          <table class="table table-hover api-key-table">
            <thead>
              <tr><th>${t.keyName}</th>${headers}</tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
        <small class="text-muted d-block api-key-help">${t.keyActionsHelp}</small>
      </div>`;
}

// Column headers apply their action to every key. Delegated because the
// dialog markup is injected after this file runs.
$(document).on("click", ".api-key-all", function () {
    let action = $(this).data("action");
    $(`.key-action[value="${action}"]`).prop("checked", true);
});

// Reads the per-key choices out of an open dialog, as {delete: [], revoke: []}.
function readKeyActions() {
    let actions = { delete: [], revoke: [] };
    $(".key-action:checked").each(function () {
        let choice = $(this).val();
        if (choice === "delete" || choice === "revoke") {
            actions[choice].push(String($(this).data("key-id")));
        }
    });
    return actions;
}

// Applies the chosen key actions: DELETE removes a key, POST .../revoke
// invalidates its tokens. Returns the ids that could not be applied.
async function applyKeyActions(userId, actions, token) {
    let failed = [];
    let calls = [];
    actions.delete.forEach(id => calls.push(
        { id: id, url: `/api/v2/users/${userId}/key/${id}`, method: 'DELETE' }));
    actions.revoke.forEach(id => calls.push(
        { id: id, url: `/api/v2/users/${userId}/key/${id}/revoke`, method: 'POST' }));

    for (const call of calls) {
        try {
            let res = await fetch(call.url, {
                method: call.method,
                headers: { 'X-XSRFToken': token },
            });
            let responseData = await res.json();
            if (responseData.status !== "ok") {
                failed.push(call.id);
            }
        } catch (error) {
            // Reported back to the admin as a failed key, but log the cause
            console.warn(`API key ${call.method} failed for ${call.id}`, error);
            failed.push(call.id);
        }
    }
    return failed;
}

// Maps key ids back to names for the confirmation message.
function keyNamesFor(keys, ids) {
    return (keys || []).filter(k => ids.includes(String(k.id))).map(k => k.name);
}

$(".edit_password").on("click", async function () {
    const token = getCookie("_xsrf");
    let el = $(this);
    let user_id = el.data('id');
    let keys = await fetchApiKeys(user_id);
    bootbox.dialog({
        message: `
    <form class="form" id='infos' action=''>
      <div class="form-group">
        <label for="new_password">${el.data("translate1")}</label>
        <input class="form-control" type='password' id="password0" name='new_password' /><br>
      </div>
      <div class="form-group">
        <label for="confirm_password">${el.data("translate2")}</label>
        <input class="form-control" type='password' id="password1" name='confirm_password' />
      </div>
      ${buildApiKeysBlock(keys)}
    </form>
  `,
        buttons: {
            cancel: {
                label: "Cancel",
                className: "btn-secondary"
            },
            confirm: {
                label: "OK",
                className: "btn-primary",
                callback: function () {
                    let pw0 = document.getElementById("password0").value;
                    let pw1 = document.getElementById("password1").value;
                    if (!pw0 || pw0 !== pw1) {
                        bootbox.alert({
                            title: "Error",
                            message: "Passwords must match"
                        });
                        return false;
                    }

                    let keyActions = readKeyActions();
                    (async () => {
                        // Apply key actions first: the password change ends
                        // this session, so it has to be the last call.
                        await applyKeyActions(user_id, keyActions, token);
                        let res = await fetch(`/api/v2/users/${user_id}`, {
                            method: 'PATCH',
                            headers: { 'X-XSRFToken': token },
                            body: JSON.stringify({ "password": pw0.toString() }),
                        });
                        let responseData = await res.json();

                        if (responseData.status === "ok") {
                            bootbox.hideAll();
                        } else {
                            bootbox.hideAll();
                            bootbox.alert({
                                title: responseData.status,
                                message: responseData.error_data
                            });
                        }
                    })();
                }
            }
        }
    });
});

$(".edit_user").on("click", function () {
    const token = getCookie("_xsrf");
    let username = $(this).data('name');
    let user_id = $(this).data('id');
    bootbox.confirm(`<form class="form" id='infos' action=''>\
      <div class="form-group">
      <label for="username">${$(this).data("translate")}</label>
      <input class="form-control" type='text' name='username' id="username_field" value=${username} /><br/>\
      </div>
      </form>`, async function (result) {
        if (result) {
            let new_username = $("#username_field").val();
            let res = await fetch(`/api/v2/users/${user_id}`, {
                method: 'PATCH',
                headers: {
                    'X-XSRFToken': token
                },
                body: JSON.stringify({ "username": new_username }),
            });
            let responseData = await res.json();
            if (responseData.status === "ok") {
                $(`#user_${user_id}`).html(` ${new_username}`)
                $(`#username_${user_id}`).data('name', new_username);
            } else {

                bootbox.alert({
                    title: responseData.error,
                    message: responseData.error_data
                });
            }
        }
    }
    )
});

function generatePassword(length) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
    let pass = '';
    const array = new Uint32Array(length);
    crypto.getRandomValues(array);
    for (let i = 0; i < length; i++) {
        pass += chars[array[i] % chars.length];
    }
    return pass;
}

$(".reset_password").on("click", async function () {
    const token = getCookie("_xsrf");
    let el = $(this);
    let resetUserId = el.data("id");
    let resetUsername = escapeHtml(el.data("username"));

    // Read translations from data attributes
    let tResetPassword = el.data("t-reset-password") || "Reset Password";
    let tNewPassword = el.data("t-new-password") || "New Password";
    let tGenerateRandom = el.data("t-generate-random") || "Generate Random";
    let tPasswordLength = el.data("t-password-length") || "Password Length";
    let tRequireChangeLabel = el.data("t-require-change-label") || "Require password change on next login";
    let tExpiresIn = el.data("t-expires-in") || "Expires In";
    let tSetPassword = el.data("t-set-password") || "Set Password";
    let tPasswordGenerated = el.data("t-password-generated") || "Password Set Successfully";
    let tCopyPassword = el.data("t-copy-password") || "Copy Password";
    let tCancel = el.data("t-cancel") || "Cancel";
    let tResetError = el.data("t-reset-error") || "Failed to reset password. Please try again.";
    let keyStrings = apiKeyStrings();

    let apiKeys = await fetchApiKeys(resetUserId);

    // Build expiry options from presets
    let presets = el.data("presets") || [];
    let defaultExpiry = el.data("default-expiry");
    let expiryOptions = '';
    for (const p of presets) {
        let safeLabel = escapeHtml(p.label);
        let selected = (String(p.hours) === String(defaultExpiry)) ? ' selected' : '';
        let val = (p.hours === null) ? -1 : p.hours;
        expiryOptions += '<option value="' + val + '"' + selected + '>' + safeLabel + '</option>';
    }

    bootbox.dialog({
        title: tResetPassword + " - " + resetUsername,
        message: `
        <form class="form" id="reset-password-form">
          <div class="form-group">
            <label for="reset_password_field">${tNewPassword}</label>
            <div class="input-group">
              <input type="text" class="form-control" id="reset_password_field"
                placeholder="${tNewPassword}" autocomplete="off">
              <div class="input-group-append">
                <button class="btn btn-outline-info" type="button" id="btn_generate_password">
                  <i class="ph-fill ph-dice-five"></i>
                  ${tGenerateRandom}
                </button>
              </div>
            </div>
          </div>
          <div class="form-group mt-3">
            <label for="reset_pw_length">${tPasswordLength}</label>
            <input type="number" class="form-control" id="reset_pw_length" value="16" min="8" max="128">
          </div>
          <div class="form-group mt-3">
            <div class="form-check" style="text-align:left">
              <input type="checkbox" class="form-check-input" id="require_change" checked>
              <label class="form-check-label" for="require_change">
                ${tRequireChangeLabel}
              </label>
            </div>
          </div>
          <div class="form-group mt-3" id="expiry_group">
            <label for="reset_expires">${tExpiresIn}</label>
            <select class="form-control" id="reset_expires" name="expires">
              ${expiryOptions}
            </select>
          </div>
          ${buildApiKeysBlock(apiKeys)}
        </form>
      `,
        buttons: {
            cancel: {
                label: tCancel,
                className: "btn-secondary"
            },
            confirm: {
                label: tSetPassword,
                className: "btn-warning",
                callback: function () {
                    let password = $("#reset_password_field").val();
                    if (!password || password.length < 8) {
                        bootbox.alert({
                            title: "Error",
                            message: "Password must be at least 8 characters."
                        });
                        return false;
                    }
                    let requireChange = $("#require_change").is(":checked");
                    let body = {
                        password: password,
                        require_password_change: requireChange,
                    };
                    if (requireChange) {
                        body.expires_hours = Number.parseInt($("#reset_expires").val(), 10);
                    }
                    let keyActions = readKeyActions();
                    // Names for the confirmation, read before the keys change
                    let deletedNames = keyNamesFor(apiKeys, keyActions.delete);
                    let revokedNames = keyNamesFor(apiKeys, keyActions.revoke);

                    (async () => {
                        try {
                            let failed = await applyKeyActions(
                                resetUserId, keyActions, token);
                            let res = await fetch(`/api/v2/users/${resetUserId}/reset-password`, {
                                method: 'POST',
                                headers: {
                                    'X-XSRFToken': token,
                                    'Content-Type': 'application/json',
                                },
                                body: JSON.stringify(body),
                            });
                            let responseData = await res.json();

                            if (responseData.status === "ok") {
                                let noticeText = "";
                                if (requireChange) {
                                    noticeText += '<p class="text-info mt-2"><i class="ph-fill ph-info"></i> ' + tRequireChangeLabel + '</p>';
                                    if (responseData.data.expires) {
                                        noticeText += '<small class="text-muted">Expires: '
                                            + escapeHtml(responseData.data.expires) + '</small>';
                                    }
                                }
                                if (revokedNames.length) {
                                    noticeText += '<p class="text-info mt-2"><i class="ph-fill ph-key"></i> '
                                        + keyStrings.keysRevoked + ' ' + escapeHtml(revokedNames.join(", ")) + '</p>';
                                }
                                if (deletedNames.length) {
                                    noticeText += '<p class="text-warning mt-2"><i class="ph-fill ph-trash-simple"></i> '
                                        + keyStrings.keysDeleted + ' ' + escapeHtml(deletedNames.join(", ")) + '</p>';
                                }
                                if (failed.length) {
                                    noticeText += '<p class="text-danger mt-2"><i class="ph-fill ph-warning"></i> '
                                        + keyStrings.keyActionFailed + ' ' + escapeHtml(failed.join(", ")) + '</p>';
                                }
                                bootbox.alert({
                                    title: tPasswordGenerated,
                                    message: `
                      <div class="form-group">
                        <label>${tNewPassword}</label>
                        <div class="input-group">
                          <input type="text" class="form-control" id="generated-password" readonly>
                          <div class="input-group-append">
                            <button class="btn btn-outline-primary" type="button"
                              onclick="navigator.clipboard.writeText(document.getElementById('generated-password').value)">
                              <i class="ph-fill ph-copy"></i>
                              ${tCopyPassword}
                            </button>
                          </div>
                        </div>
                        ` + noticeText + `
                      </div>
                    `,
                                });
                                setTimeout(function () {
                                    document.getElementById('generated-password').value = responseData.data.password;
                                }, 100);
                            } else {
                                bootbox.alert({
                                    title: $("<div>").text(responseData.error).html(),
                                    message: $("<div>").text(responseData.error_data).html()
                                });
                            }
                        } catch (error) {
                            // Shown to the admin as a generic failure; log the cause
                            console.warn("Password reset request failed", error);
                            bootbox.alert({
                                title: "Error",
                                message: tResetError
                            });
                        }
                    })();
                }
            }
        }
    });

    // Wire up generate button after dialog renders
    setTimeout(function () {
        $("#btn_generate_password").on("click", function () {
            let len = Number.parseInt($("#reset_pw_length").val(), 10) || 16;
            $("#reset_password_field").val(generatePassword(len));
        });
        // Toggle expiry visibility based on require change checkbox
        $("#require_change").on("change", function () {
            if ($(this).is(":checked")) {
                $("#expiry_group").show();
            } else {
                $("#expiry_group").hide();
            }
        });
    }, 200);
});
