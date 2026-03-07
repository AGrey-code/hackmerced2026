function render(userHtml) {
  document.getElementById('out').innerHTML = userHtml;
  eval(userHtml);
}
