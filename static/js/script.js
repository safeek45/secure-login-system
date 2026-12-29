/**
 * static/js/script.js - Client-side UX enhancements for Secure Login System.
 *
 * NOTE: Client-side validation improves user experience ONLY.
 * All critical security checks are ALWAYS enforced on the Flask backend.
 */

document.addEventListener("DOMContentLoaded", () => {
    // 1. Password visibility toggles
    document.querySelectorAll(".sls-toggle-pw").forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-target");
            const input = document.getElementById(targetId);
            if (!input) return;

            const icon = btn.querySelector("i");
            const isHidden = input.type === "password";
            input.type = isHidden ? "text" : "password";

            if (icon) {
                icon.classList.toggle("bi-eye", !isHidden);
                icon.classList.toggle("bi-eye-slash", isHidden);
            }
        });
    });

    // 2. Real-time password strength indicator
    const passwordInput = document.getElementById("password");
    const strengthBar = document.getElementById("strengthBar");
    const strengthLabel = document.getElementById("strengthLabel");
    const rulesList = document.getElementById("passwordRules");
    const confirmInput = document.getElementById("confirm_password");
    const matchFeedback = document.getElementById("matchFeedback");

    if (passwordInput && strengthBar && strengthLabel && rulesList) {
        const checks = {
            length: (pw) => pw.length >= 10,
            upper: (pw) => /[A-Z]/.test(pw),
            lower: (pw) => /[a-z]/.test(pw),
            number: (pw) => /[0-9]/.test(pw),
            special: (pw) => /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>/?`~]/.test(pw),
        };

        const updateStrength = () => {
            const pw = passwordInput.value;
            let passed = 0;

            Object.entries(checks).forEach(([ruleName, testFn]) => {
                const li = rulesList.querySelector(`[data-rule="${ruleName}"]`);
                const icon = li ? li.querySelector("i") : null;
                const ok = testFn(pw);
                if (ok) passed += 1;

                if (li) {
                    li.classList.toggle("valid", ok);
                }
                if (icon) {
                    icon.classList.toggle("bi-check-circle-fill", ok);
                    icon.classList.toggle("bi-circle", !ok);
                }
            });

            const percent = pw.length === 0 ? 0 : (passed / 5) * 100;
            strengthBar.style.width = `${percent}%`;
            strengthBar.className = "progress-bar";

            if (pw.length === 0) {
                strengthLabel.textContent = "Enter password";
                strengthLabel.className = "small fw-semibold text-secondary";
            } else if (passed <= 2) {
                strengthBar.classList.add("bg-danger");
                strengthLabel.textContent = "Weak";
                strengthLabel.className = "small fw-semibold text-danger";
            } else if (passed <= 4) {
                strengthBar.classList.add("bg-warning");
                strengthLabel.textContent = "Moderate";
                strengthLabel.className = "small fw-semibold text-warning";
            } else {
                strengthBar.classList.add("bg-success");
                strengthLabel.textContent = "Strong";
                strengthLabel.className = "small fw-semibold text-success";
            }

            if (confirmInput && matchFeedback) {
                updateMatch();
            }
        };

        passwordInput.addEventListener("input", updateStrength);
    }

    // 3. Confirm password match indicator
    const updateMatch = () => {
        if (!passwordInput || !confirmInput || !matchFeedback) return;
        const p1 = passwordInput.value;
        const p2 = confirmInput.value;

        if (!p2) {
            matchFeedback.textContent = "";
            matchFeedback.className = "small mt-1";
            return;
        }
        if (p1 === p2) {
            matchFeedback.textContent = "Passwords match.";
            matchFeedback.className = "small mt-1 text-success";
        } else {
            matchFeedback.textContent = "Passwords do not match.";
            matchFeedback.className = "small mt-1 text-danger";
        }
    };

    if (confirmInput && passwordInput && matchFeedback) {
        confirmInput.addEventListener("input", updateMatch);
    }

    // 4. Digits-only filter for 6-digit OTP inputs
    const otpInput = document.getElementById("otp_code");
    if (otpInput) {
        otpInput.addEventListener("input", () => {
            otpInput.value = otpInput.value.replace(/\D/g, "").slice(0, 6);
        });
    }
});
