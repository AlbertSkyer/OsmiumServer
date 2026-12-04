const byId = id => document.getElementById(id);
const form = byId("auth-form");
const button = byId("submit");
let registration = false;
let captchaId;
let verifyEmail = true;
let captchaScript;
let verifying = false;

function showMessage(text, error = false) {
  const status = byId("auth-message");
  status.textContent = text;
  status.toggleAttribute("data-error", error);
}

async function request(path, input) {
  const options = input === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input)
  };
  const response = await fetch("/api/" + path, options);
  if (!response.ok) {
    const error = [400, 429].includes(response.status) ? await response.json().catch(() => null) : null;
    const code = error?.code;
    throw new Error(code === "CP-4026" || code === "CP-1015" ? code : "CP-" + response.status);
  }
  return response.json();
}

function showError(error) {
  if (error?.message === "CP-4026") return showMessage("今日注册用户已达上限", true);
  if (error?.message === "CP-1015") return showMessage("密码不能与邮箱相同。", true);
  showMessage(`错误码 ${/^CP-\d{3}$/.test(error?.message) ? error.message : "CP-000"}`, true);
}

function loadCaptchaScript() {
  if (typeof window.initGeetest4 === "function") return Promise.resolve();
  return captchaScript ??= new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://static.geetest.com/v4/gt4.js";
    const fail = () => {
      clearTimeout(deadline);
      script.remove();
      reject(new Error("CP-503"));
    };
    const deadline = setTimeout(fail, 12000);
    script.onload = () => {
      if (typeof window.initGeetest4 !== "function") return fail();
      clearTimeout(deadline);
      resolve();
    };
    script.onerror = fail;
    document.head.append(script);
  }).catch(error => {
    captchaScript = undefined;
    throw error;
  });
}

async function verifyHuman() {
  if (!captchaId) throw new Error("CP-503");
  if (verifying) throw new Error("CP-429");
  verifying = true;
  try {
    await loadCaptchaScript();
    return await new Promise((resolve, reject) => {
      let widget;
      let settled = false;
      const finish = (proof, code = "CP-403") => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        try { widget?.destroy(); } catch {}
        if (proof?.lot_number) resolve(proof);
        else reject(new Error(code));
      };
      const deadline = setTimeout(() => finish(null, "CP-503"), 120000);
      try {
        window.initGeetest4({ captchaId, product: "bind", language: "zho" }, instance => {
          if (settled) return instance.destroy();
          widget = instance;
          instance.onSuccess(() => finish(instance.getValidate()));
          instance.onError(() => finish(null, "CP-503"));
          instance.onClose(() => finish(null));
          instance.onReady(() => { if (!settled) instance.showCaptcha(); });
        });
      } catch { finish(null, "CP-503"); }
    });
  } finally {
    verifying = false;
  }
}

function changeMode(register) {
  registration = register;
  byId("auth-title").textContent = register ? "注册" : "登录";
  byId("intro").textContent = register ? "创建贡献者账户。" : "使用贡献者账户登录。";
  byId("login-tab").setAttribute("aria-pressed", String(!register));
  byId("register-tab").setAttribute("aria-pressed", String(register));
  byId("verification").hidden = !register || !verifyEmail;
  byId("code-field").hidden = byId("send-code").hidden = !verifyEmail;
  form.elements.code.required = register && verifyEmail;
  form.elements.code.disabled = !register || !verifyEmail;
  form.elements.password.autocomplete = register ? "new-password" : "current-password";
  button.textContent = register ? "注册" : "登录";
  showMessage("");
}

byId("login-tab").onclick = () => changeMode(false);
byId("register-tab").onclick = () => changeMode(true);
byId("send-code").onclick = async event => {
  const send = event.currentTarget;
  if (!form.elements.email.reportValidity()) return;
  send.disabled = true;
  try {
    await request("send-code", { email: form.elements.email.value,
      captcha: await verifyHuman() });
    showMessage("请检查邮箱中的验证码。");
  } catch (error) {
    showError(error);
  } finally {
    send.disabled = false;
  }
};

form.onsubmit = async event => {
  event.preventDefault();
  const register = registration;
  const input = Object.fromEntries(new FormData(form));
  if (register && input.password.normalize("NFKC").trim().toLowerCase() ===
      input.email.normalize("NFKC").trim().toLowerCase()) {
    showError(new Error("CP-1015"));
    form.elements.password.focus();
    return;
  }
  button.disabled = true;
  showMessage("");
  try {
    input.captcha = await verifyHuman();
    await request(register ? "register" : "login", input);
    if (register) {
      changeMode(false);
      form.elements.password.value = "";
      form.elements.code.value = "";
      showMessage("注册成功，请登录。");
      form.elements.password.focus();
    } else {
      form.reset();
      location.replace("/workspace");
    }
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
};

request("config").then(config => {
  captchaId = config.captchaId;
  verifyEmail = config.verifyEmail === true;
  byId("auth-tabs").hidden = !config.canRegister;
  if (!captchaId) throw new Error("CP-503");
  button.disabled = false;
}).catch(showError);
