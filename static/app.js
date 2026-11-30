(() => {
    const body = document.body;

    if (!body) return;

    if (window.matchMedia("(max-width: 900px)").matches) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "mobile-menu-button";
        button.setAttribute("aria-label", "Ouvrir le menu");
        button.setAttribute("aria-expanded", "false");
        button.innerHTML = '<span></span><span></span><span></span>';
        document.body.prepend(button);

        const toggleMenu = (open) => {
            body.classList.toggle("menu-open", open);
            button.setAttribute("aria-expanded", String(open));
        };

        button.addEventListener("click", () => {
            toggleMenu(!body.classList.contains("menu-open"));
        });

        document.addEventListener("click", (event) => {
            if (
                body.classList.contains("menu-open") &&
                !event.target.closest(".sidebar") &&
                !event.target.closest(".mobile-menu-button")
            ) {
                toggleMenu(false);
            }
        });

        document.querySelectorAll(".sidebar .nav-link").forEach((link) => {
            link.addEventListener("click", () => toggleMenu(false));
        });
    }

    document.querySelectorAll("button[type='submit']").forEach((button) => {
        const form = button.closest("form");
        if (!form) return;
        form.addEventListener("submit", () => {
            button.disabled = true;
            button.classList.add("is-loading");
            window.setTimeout(() => {
                button.disabled = false;
                button.classList.remove("is-loading");
            }, 2500);
        });
    });
})();
