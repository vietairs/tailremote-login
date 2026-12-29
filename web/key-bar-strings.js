// Words of the keys above the on-screen keyboard. A key is 47px wide, so a word has about eight
// letters. Key names (esc, ctrl, home) are not translated.
// These texts are here because packages do not contain web/i18n/. Not yet checked by native speakers.
export const KEY_BAR_STRINGS = {
  en: {
    copy: 'copy', cut: 'cut', undo: 'undo', redo: 'redo', all: 'all', save: 'save', find: 'find',
    apps: 'apps', search: 'search', stop: 'stop', clear: 'clear', suspend: 'suspend', start: 'start', end: 'end',
    desktop: 'desktop', files: 'files', run: 'run', tasks: 'tasks', settings: 'settings', history: 'history',
    hide: 'Hide keyboard', paste: 'Paste', left: 'Left arrow', down: 'Down arrow', up: 'Up arrow', right: 'Right arrow', stays: 'stays held',
  },
  'zh-Hans': {
    copy: '复制', cut: '剪切', undo: '撤销', redo: '重做', all: '全选', save: '保存', find: '查找',
    apps: '应用', search: '搜索', stop: '停止', clear: '清屏', suspend: '挂起', start: '行首', end: '行尾',
    desktop: '桌面', files: '文件', run: '运行', tasks: '任务', settings: '设置', history: '历史',
    hide: '隐藏键盘', paste: '粘贴', left: '左箭头', down: '下箭头', up: '上箭头', right: '右箭头', stays: '保持按住',
  },
  'zh-Hant': {
    copy: '複製', cut: '剪下', undo: '復原', redo: '重做', all: '全選', save: '儲存', find: '尋找',
    apps: '程式', search: '搜尋', stop: '停止', clear: '清除', suspend: '暫停', start: '行首', end: '行尾',
    desktop: '桌面', files: '檔案', run: '執行', tasks: '工作', settings: '設定', history: '記錄',
    hide: '隱藏鍵盤', paste: '貼上', left: '向左鍵', down: '向下鍵', up: '向上鍵', right: '向右鍵', stays: '持續按住',
  },
  ja: {
    copy: 'コピー', cut: 'カット', undo: '取り消す', redo: 'やり直す', all: '全選択', save: '保存', find: '検索',
    apps: 'アプリ', search: '検索', stop: '停止', clear: '消去', suspend: '中断', start: '行頭', end: '行末',
    desktop: 'デスクトップ', files: 'ファイル', run: '実行', tasks: 'タスク', settings: '設定', history: '履歴',
    hide: 'キーボードを閉じる', paste: 'ペースト', left: '左矢印', down: '下矢印', up: '上矢印', right: '右矢印', stays: '押したまま',
  },
  ko: {
    copy: '복사', cut: '잘라내기', undo: '취소', redo: '다시', all: '모두', save: '저장', find: '찾기',
    apps: '앱', search: '검색', stop: '중지', clear: '지우기', suspend: '일시정지', start: '줄 처음', end: '줄 끝',
    desktop: '바탕화면', files: '파일', run: '실행', tasks: '작업', settings: '설정', history: '기록',
    hide: '키보드 숨기기', paste: '붙여넣기', left: '왼쪽 화살표', down: '아래쪽 화살표', up: '위쪽 화살표', right: '오른쪽 화살표', stays: '계속 누름',
  },
  de: {
    copy: 'Kopie', cut: 'Schnitt', undo: 'zurück', redo: 'wieder', all: 'alles', save: 'sichern', find: 'finden',
    apps: 'Apps', search: 'Suche', stop: 'Stopp', clear: 'leeren', suspend: 'Pause', start: 'Anfang', end: 'Ende',
    desktop: 'Desktop', files: 'Dateien', run: 'starten', tasks: 'Fenster', settings: 'Einst.', history: 'Verlauf',
    hide: 'Tastatur ausblenden', paste: 'Einfügen', left: 'Pfeil nach links', down: 'Pfeil nach unten', up: 'Pfeil nach oben', right: 'Pfeil nach rechts', stays: 'bleibt gedrückt',
  },
  fr: {
    copy: 'copier', cut: 'couper', undo: 'annuler', redo: 'rétablir', all: 'tout', save: 'sauver', find: 'trouver',
    apps: 'apps', search: 'cherche', stop: 'arrêt', clear: 'effacer', suspend: 'pause', start: 'début', end: 'fin',
    desktop: 'bureau', files: 'fichiers', run: 'lancer', tasks: 'tâches', settings: 'réglages', history: 'récents',
    hide: 'Masquer le clavier', paste: 'Coller', left: 'Flèche gauche', down: 'Flèche bas', up: 'Flèche haut', right: 'Flèche droite', stays: 'reste enfoncée',
  },
  es: {
    copy: 'copiar', cut: 'cortar', undo: 'deshac.', redo: 'rehacer', all: 'todo', save: 'guardar', find: 'buscar',
    apps: 'apps', search: 'buscar', stop: 'parar', clear: 'limpiar', suspend: 'pausar', start: 'inicio', end: 'fin',
    desktop: 'escrit.', files: 'archivos', run: 'ejecutar', tasks: 'tareas', settings: 'ajustes', history: 'historial',
    hide: 'Ocultar teclado', paste: 'Pegar', left: 'Flecha izquierda', down: 'Flecha abajo', up: 'Flecha arriba', right: 'Flecha derecha', stays: 'se mantiene pulsada',
  },
  pt: {
    copy: 'copiar', cut: 'cortar', undo: 'desfazer', redo: 'refazer', all: 'tudo', save: 'salvar', find: 'localizar',
    apps: 'apps', search: 'buscar', stop: 'parar', clear: 'limpar', suspend: 'pausar', start: 'início', end: 'fim',
    desktop: 'desktop', files: 'arquivos', run: 'executar', tasks: 'tarefas', settings: 'ajustes', history: 'histórico',
    hide: 'Ocultar teclado', paste: 'Colar', left: 'Seta para a esquerda', down: 'Seta para baixo', up: 'Seta para cima', right: 'Seta para a direita', stays: 'permanece pressionada',
  },
};
