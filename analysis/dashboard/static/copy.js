document.addEventListener("click", (event) => {
  const button = event.target.closest(".copy");
  if (!button) return;
  const value = button.dataset.copy || "";
  navigator.clipboard.writeText(value).then(() => {
    const previous = button.textContent;
    button.textContent = "✓";
    setTimeout(() => {
      button.textContent = previous;
    }, 900);
  });
});
