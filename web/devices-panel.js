import { api, askToSignIn, needsSignIn } from './api.js';
import { getLanguage } from './i18n.js';
import { loginErrorText, loginState, loginText } from './login.js';
import { canUsePasskeys, savePasskey } from './login-passkey.js';
import { el } from './panel-stream.js';

function dateText(seconds) {
  return new Intl.DateTimeFormat(getLanguage(), { dateStyle: 'medium', timeStyle: 'short' }).format(seconds * 1000);
}

// Runs `work` when pressed. If that fails, `problem` says why.
function actionButton(problem, label, css, work) {
  const node = el('button', label, css);
  node.type = 'button';
  node.onclick = async () => {
    node.disabled = true;
    problem.textContent = '';
    try {
      await work();
    } catch (error) {
      node.disabled = false;
      showProblem(problem, error);
    }
  };
  return node;
}

// Opens the sign-in card if the sign-in ended. Else `problem` shows the error, and a button for
// signing in again if the sign-in is too old for what was asked.
export function showProblem(problem, error) {
  if (needsSignIn(error)) {
    askToSignIn(error);
    return;
  }
  problem.textContent = loginErrorText(error);
  if (error.code !== 'login-recent') return;
  problem.append(' ', actionButton(problem, loginText('title'), 'deviceAction', () => askToSignIn(error)));
}

export async function renderDevicesPanel(content) {
  const box = el('div', null, 'devicesPanel');
  const problem = el('p', null, 'updateError');
  problem.setAttribute('role', 'alert');
  const button = (label, css, work) => actionButton(problem, label, css, work);
  box.append(el('div', loginText('devices'), 'updateTitle'), problem);
  content.replaceChildren(box);

  const row = (item, details, action) => {
    const node = el('div', null, 'displayRow deviceRow');
    const info = el('div', null, 'rowInfo');
    info.append(el('span', item.name || loginText('passkey'), 'rowTitle'));
    for (const text of details) if (text) info.append(el('span', text, 'rowMeta'));
    node.append(info);
    if (action) {
      action.setAttribute('aria-label', action.textContent + ': ' + item.name);
      node.append(action);
    }
    return node;
  };

  // Removing something redraws the list, so the keyboard needs a new place to start from.
  const redraw = async () => {
    // All panels share one element, so another panel may be open by now.
    if (!box.isConnected) return;
    await renderDevicesPanel(content);
    content.querySelector('.devicesPanel button')?.focus();
  };

  let list;
  try {
    list = await api('/api/auth/devices');
  } catch (error) {
    if (box.isConnected) showProblem(problem, error);
    return;
  }
  if (!box.isConnected) return;

  const { passkeys: canSave, listener } = loginState() || {};
  const canRemove = listener === 'tailscale';
  box.append(el('div', loginText('signedIn'), 'sub'));
  for (const item of list.signIns || []) {
    box.append(row(item, [
      [item.current && loginText('thisDevice'), item.method && loginText(item.method), item.address].filter(Boolean).join(' · '),
      loginText('added', { date: dateText(item.createdAt) }),
      !item.current && loginText('lastUsed', { date: dateText(item.lastUsedAt) }),
    ], !item.current && canRemove && button(loginText('signOut'), 'deviceAction', async () => {
      await api('/api/auth/devices/' + encodeURIComponent(item.id), 'DELETE');
      await redraw();
    })));
  }

  const passkeys = list.passkeys || [];
  if (passkeys.length || canSave) box.append(el('div', loginText('passkeys'), 'sub'));
  for (const item of passkeys) {
    box.append(row(item, [
      loginText('added', { date: dateText(item.createdAt) }),
      item.currentName === false && loginText('oldName'),
    ], canRemove && button(loginText('remove'), 'deviceAction', async () => {
      await api('/api/auth/passkeys/' + encodeURIComponent(item.id), 'DELETE');
      await redraw();
    })));
  }
  if (canSave && canUsePasskeys()) {
    box.append(button(loginText('savePasskey'), 'passkeySave', async () => {
      try {
        await savePasskey();
      } catch (error) {
        if (error.code !== 'passkey-cancelled') throw error;
        throw new Error(loginText('notSaved'));
      }
      await redraw();
    }));
  }

  box.append(el('div', null, 'panelDivider'), button(loginText('signOut'), 'signOut', async () => {
    await api('/api/auth/logout', 'POST', {});
    askToSignIn({ code: 'login-ended' });
  }));
}
