document.addEventListener("htmx:configRequest", (event) => {
  if (event.detail.verb === "get") return;
  const meta = document.querySelector('meta[name="csrf-token"]');
  if (meta) event.detail.headers["X-CSRF-Token"] = meta.content;
});

document.addEventListener("htmx:responseError", (event) => {
  const status = event.detail.xhr.status;
  const message = status === 403 ? "You do not have permission to do that." : `Request failed (${status}).`;
  const flash = document.getElementById("flash");
  if (flash) {
    flash.textContent = message;
    flash.hidden = false;
  }
});

const closeDrawer = () => {
  const drawer = document.getElementById("drawer");
  if (drawer) drawer.innerHTML = "";
};

document.addEventListener("click", (event) => {
  if (event.target.closest("[data-close-drawer]")) closeDrawer();
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeDrawer();
});
