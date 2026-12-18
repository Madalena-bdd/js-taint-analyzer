dados = document.URL;
seguro = DOMPurify.sanitize(dados);
document.write(seguro);