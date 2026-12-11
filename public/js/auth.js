
const form = document.getElementById("auth-form");
const title = document.getElementById("auth-title");
const description = document.getElementById("auth-description");
const emailInput = document.getElementById("email");
const passwordInput = document.getElementById("password");
const confirmPassword = document.getElementById("confirm-password");
const confirmSection = document.getElementById("confirm-section");
const submitBtn = document.getElementById("submit-btn");
const switchBtn = document.getElementById("switch-btn");
const switchText = document.getElementById("switch-text");
const message = document.getElementById("auth-message");

let registering = false;

function showMessage(text, success = false) {
    message.textContent = text;
    message.className = success ? "online" : "offline";
}

function setMode(register) {
    registering = register;

    title.textContent = register
        ? "Create account"
        : "Welcome back";

    description.textContent = register
        ? "Create your CyberSentinel account."
        : "Sign in to your security workspace.";

    confirmSection.hidden = !register;
    confirmPassword.required = register;

    passwordInput.autocomplete = register
        ? "new-password"
        : "current-password";

    submitBtn.textContent = register
        ? "Create account"
        : "Sign in securely";

    switchText.textContent = register
        ? "Already have an account?"
        : "Don't have an account?";

    switchBtn.textContent = register
        ? "Sign in"
        : "Create account";

    passwordInput.value = "";
    confirmPassword.value = "";
    message.textContent = "";
}

switchBtn.addEventListener("click", () => {
    setMode(!registering);
});

form.addEventListener("submit", async event => {
    event.preventDefault();

    const email = emailInput.value.trim();
    const password = passwordInput.value;

    if (registering) {
        if ([...password].length < 15) {
            return showMessage(
                "Password must contain at least 15 characters."
            );
        }

        if (password !== confirmPassword.value) {
            return showMessage("Passwords do not match.");
        }
    }

    submitBtn.disabled = true;
    switchBtn.disabled = true;

    showMessage("Processing request...", true);

    try {
        const endpoint = registering
            ? "/api/auth/register"
            : "/api/auth/login";

        const response = await fetch(endpoint, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CS-Request": "1"
            },
            body: JSON.stringify({
                email,
                password
            }),
            signal: AbortSignal.timeout(15000)
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Request failed"
            );
        }

        if (registering) {
            setMode(false);

            showMessage(data.message, true);
        } else {
            window.location.replace("/");
        }

    } catch (error) {
        showMessage(error.message || "Connection failed");

    } finally {
        submitBtn.disabled = false;
        switchBtn.disabled = false;
    }
});
