(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };

  function setStatus(id, message, isError) {
    var el = $(id);
    el.textContent = message;
    el.classList.toggle('bad', !!isError);
    el.classList.toggle('ok', !isError && !!message);
  }

  function setBusy(button, busy, label) {
    button.disabled = busy;
    if (busy) {
      button.dataset.label = button.textContent;
      button.textContent = label;
    } else {
      button.textContent = button.dataset.label || button.textContent;
      delete button.dataset.label;
    }
  }

  function showOutput(id, value) {
    var el = $(id);
    el.textContent = value;
    el.hidden = !value;
  }

  function apiError(data, status) {
    var message = data && data.error && typeof data.error.message === 'string'
      ? data.error.message
      : '';
    if (status === 401 || status === 403) return 'Ключ недействителен или у него нет доступа к этому API.';
    if (status === 404) return 'Отчёт не найден. Сначала проверьте объект на сайте VirusTotal.';
    if (status === 429) return 'Лимит запросов API исчерпан. Повторите позже.';
    return message || ('Провайдер API ответил с кодом ' + status + '.');
  }

  function encodeUrlId(value) {
    var bytes = new TextEncoder().encode(value);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function virusTotalResource(kind, raw) {
    var value = raw.trim();
    if (!value || value.length > 2048) throw new Error('Введите значение не длиннее 2048 символов.');
    if (kind === 'url') {
      var url;
      try { url = new URL(value); } catch (e) { throw new Error('Введите полный корректный URL.'); }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('Поддерживаются только URL с http:// или https://.');
      if (url.username || url.password) throw new Error('Удалите имя пользователя и пароль из URL перед отправкой.');
      return 'urls/' + encodeUrlId(url.href);
    }
    if (kind === 'domain') {
      if (/[\/?#@:]/.test(value)) throw new Error('Введите только доменное имя без пути и порта.');
      var domain;
      try { domain = new URL('https://' + value).hostname; } catch (e) { throw new Error('Некорректное доменное имя.'); }
      if (!domain || domain.indexOf('.') < 0 || domain.length > 253) throw new Error('Некорректное доменное имя.');
      return 'domains/' + encodeURIComponent(domain.replace(/\.$/, '').toLowerCase());
    }
    if (kind === 'ip_addresses') {
      var ipUrl;
      try {
        ipUrl = new URL(value.indexOf(':') >= 0 ? 'http://[' + value + ']/' : 'http://' + value + '/');
      } catch (e) { throw new Error('Введите корректный IPv4- или IPv6-адрес.'); }
      var ip = ipUrl.hostname.replace(/^\[|\]$/g, '');
      if (ipUrl.pathname !== '/' || ipUrl.search || ipUrl.hash || ipUrl.port ||
        (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip) && ip.indexOf(':') < 0)) {
        throw new Error('Введите только IPv4- или IPv6-адрес.');
      }
      if (ip.indexOf('.') >= 0 && ip.split('.').some(function (part) { return Number(part) > 255; })) {
        throw new Error('Некорректный IPv4-адрес.');
      }
      return 'ip_addresses/' + encodeURIComponent(ip);
    }
    if (kind === 'files') {
      if (!/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value)) {
        throw new Error('Для поиска отчёта укажите MD5, SHA-1 или SHA-256.');
      }
      return 'files/' + value.toLowerCase();
    }
    throw new Error('Неизвестный тип объекта.');
  }

  async function responseJson(response) {
    var data;
    try { data = await response.json(); } catch (e) { throw new Error('API вернул ответ, который не удалось прочитать.'); }
    if (!response.ok) throw new Error(apiError(data, response.status));
    return data;
  }

  async function runVirusTotal() {
    var button = $('vtBtn');
    var keyInput = $('vtKey');
    var key = keyInput.value.trim();
    var resource;
    try {
      resource = virusTotalResource($('vtKind').value, $('vtValue').value);
      if (!key) throw new Error('Введите API-ключ VirusTotal.');
    } catch (e) {
      setStatus('vtStatus', e.message, true);
      showOutput('vtOutput', '');
      return;
    }

    setBusy(button, true, 'ЗАПРАШИВАЕМ…');
    setStatus('vtStatus', 'Запрашиваем только существующий отчёт VirusTotal…', false);
    showOutput('vtOutput', '');
    try {
      var response = await fetch('https://www.virustotal.com/api/v3/' + resource, {
        method: 'GET',
        headers: { 'x-apikey': key, 'accept': 'application/json' },
        cache: 'no-store'
      });
      var data = await responseJson(response);
      var attrs = data && data.data && data.data.attributes;
      if (!attrs) throw new Error('VirusTotal не вернул данные отчёта.');
      var stats = attrs.last_analysis_stats || {};
      var summary = [
        'Тип: ' + (data.data.type || 'объект'),
        'Репутация: ' + (attrs.reputation == null ? 'нет данных' : attrs.reputation),
        'Последний анализ: ' + (attrs.last_analysis_date ? new Date(attrs.last_analysis_date * 1000).toLocaleString('ru-RU') : 'нет данных'),
        'Результаты анализа: вредоносные ' + (stats.malicious || 0) +
          ', подозрительные ' + (stats.suspicious || 0) +
          ', безопасные ' + (stats.harmless || 0) +
          ', без результата ' + (stats.undetected || 0)
      ];
      showOutput('vtOutput', summary.join('\n'));
      setStatus('vtStatus', 'Отчёт получен. Это сводка стороннего сервиса, а не самостоятельное подтверждение безопасности.', false);
    } catch (e) {
      setStatus('vtStatus', e && e.name === 'TypeError'
        ? 'Не удалось связаться с VirusTotal. Проверьте сеть и поддержку CORS в браузере.'
        : (e.message || 'Ошибка запроса VirusTotal.'), true);
    } finally {
      keyInput.value = '';
      setBusy(button, false);
    }
  }

  async function runAi() {
    var button = $('aiBtn');
    var keyInput = $('aiKey');
    var key = keyInput.value.trim();
    var question = $('aiQuestion').value.trim();
    if (!question) {
      setStatus('aiStatus', 'Опишите вопрос о подключении.', true);
      showOutput('aiOutput', '');
      return;
    }
    if (!key) {
      setStatus('aiStatus', 'Введите OpenAI API-ключ.', true);
      showOutput('aiOutput', '');
      return;
    }

    setBusy(button, true, 'ОТПРАВЛЯЕМ…');
    setStatus('aiStatus', 'Отправляем вопрос напрямую в OpenAI…', false);
    showOutput('aiOutput', '');
    try {
      var response = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Authorization': 'Bearer ' + key,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          model: 'gpt-4o-mini',
          max_tokens: 500,
          messages: [
            {
              role: 'system',
              content: 'Ты помощник по домашней сети и доступности интернет-соединения. Давай безопасные общие рекомендации по диагностике Wi-Fi, DNS и провайдера. Не проси учетные данные и не предлагай взлом, перехват чужого трафика, подбор паролей или сканирование чужих сетей.'
            },
            { role: 'user', content: question }
          ]
        })
      });
      var data = await responseJson(response);
      var answer = data && data.choices && data.choices[0] &&
        data.choices[0].message && data.choices[0].message.content;
      if (typeof answer !== 'string' || !answer.trim()) throw new Error('OpenAI не вернул текстовый ответ.');
      showOutput('aiOutput', answer.trim());
      setStatus('Ответ получен. Он может содержать ошибки; перепроверьте важные рекомендации.', false);
    } catch (e) {
      setStatus('aiStatus', e && e.name === 'TypeError'
        ? 'Не удалось связаться с OpenAI. Проверьте сеть и поддержку CORS в браузере.'
        : (e.message || 'Ошибка запроса OpenAI.'), true);
    } finally {
      keyInput.value = '';
      setBusy(button, false);
    }
  }

  $('vtBtn').addEventListener('click', runVirusTotal);
  $('aiBtn').addEventListener('click', runAi);
})();
