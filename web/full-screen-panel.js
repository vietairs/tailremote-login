import { getLanguage, t } from './i18n.js';
import { el } from './panel-stream.js';

// Safari on iPhone and iPad cannot install a page by itself, so the panel says how to do it.
// These texts are here because packages do not contain web/i18n/. Not yet checked by native speakers.
export const HOME_SCREEN_STRINGS = {
  en: {
    intro: 'For full screen without the Safari bars, add TailRemote to your Home Screen:',
    share: 'Tap the Share button. If you do not see it, tap ••• first.',
    add: 'Choose “Add to Home Screen”.',
    open: 'Open TailRemote from the new icon. You may need to sign in again there.',
  },
  'zh-Hans': {
    intro: '要全屏显示且不带 Safari 工具栏，请将 TailRemote 添加到主屏幕：',
    share: '轻点“共享”按钮。如果没有看到，请先轻点 •••。',
    add: '选择“添加到主屏幕”。',
    open: '从新图标打开 TailRemote。你可能需要在那里重新登录。',
  },
  'zh-Hant': {
    intro: '若要全螢幕顯示且不含 Safari 工具列，請將 TailRemote 加入主畫面：',
    share: '點一下「分享」按鈕。如果沒有看到，請先點一下 •••。',
    add: '選擇「加入主畫面」。',
    open: '從新圖示開啟 TailRemote。你可能需要在那裡重新登入。',
  },
  ja: {
    intro: 'Safari のバーを表示せずに全画面で使うには、TailRemote をホーム画面に追加します。',
    share: '共有ボタンをタップします。見つからない場合は、先に ••• をタップします。',
    add: '「ホーム画面に追加」を選びます。',
    open: '新しいアイコンから TailRemote を開きます。もう一度サインインが必要な場合があります。',
  },
  ko: {
    intro: 'Safari 막대 없이 전체 화면으로 사용하려면 TailRemote를 홈 화면에 추가하세요.',
    share: '공유 버튼을 탭하세요. 보이지 않으면 먼저 •••를 탭하세요.',
    add: '‘홈 화면에 추가’를 선택하세요.',
    open: '새 아이콘으로 TailRemote를 여세요. 다시 로그인해야 할 수 있습니다.',
  },
  de: {
    intro: 'Für Vollbild ohne die Safari-Leisten füge TailRemote zum Home-Bildschirm hinzu:',
    share: 'Tippe auf „Teilen“. Wenn du die Taste nicht siehst, tippe zuerst auf •••.',
    add: 'Wähle „Zum Home-Bildschirm“.',
    open: 'Öffne TailRemote über das neue Symbol. Eventuell musst du dich dort erneut anmelden.',
  },
  fr: {
    intro: 'Pour le plein écran sans les barres de Safari, ajoutez TailRemote à l’écran d’accueil :',
    share: 'Touchez le bouton Partager. Si vous ne le voyez pas, touchez d’abord •••.',
    add: 'Choisissez « Sur l’écran d’accueil ».',
    open: 'Ouvrez TailRemote depuis la nouvelle icône. Vous devrez peut-être vous y reconnecter.',
  },
  es: {
    intro: 'Para usar la pantalla completa sin las barras de Safari, añade TailRemote a la pantalla de inicio:',
    share: 'Toca el botón Compartir. Si no lo ves, toca antes •••.',
    add: 'Elige «Añadir a pantalla de inicio».',
    open: 'Abre TailRemote desde el icono nuevo. Es posible que tengas que volver a iniciar sesión.',
  },
  pt: {
    intro: 'Para usar a tela cheia sem as barras do Safari, adicione o TailRemote à Tela de Início:',
    share: 'Toque no botão Compartilhar. Se ele não aparecer, toque antes em •••.',
    add: 'Escolha “Adicionar à Tela de Início”.',
    open: 'Abra o TailRemote pelo novo ícone. Talvez seja necessário entrar novamente.',
  },
};

// `enter` is missing where the browser cannot show a page in full screen.
export function renderFullScreenPanel(content, enter) {
  const text = HOME_SCREEN_STRINGS[getLanguage()] || HOME_SCREEN_STRINGS.en;
  const box = el('div', null, 'fullScreenPanel');
  box.append(el('div', t('toolbar.fullscreen'), 'updateTitle'));
  if (enter) {
    const button = el('button', t('toolbar.fullscreen'), 'updatePrimary');
    button.type = 'button';
    button.onclick = enter;
    box.append(button);
  }
  const steps = el('ol');
  for (const key of ['share', 'add', 'open']) steps.append(el('li', text[key]));
  box.append(el('p', text.intro), steps);
  content.replaceChildren(box);
}
