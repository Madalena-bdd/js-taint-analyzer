"""Policy: os padrões de vulnerabilidade e as perguntas sobre nomes.

Responde a perguntas do tipo "este nome é fonte / sanitizador / sink de que
padrões?", usando a regra de casar nomes do enunciado (secção "Vulnerability
patterns"): um nome do padrão casa com todo o nome completo que o contém como
sequência de SEGMENTOS INTEIROS (separados por pontos).

    casa("window.location.hash", "location.hash")  -> True
    casa("isURL", "URL")                           -> False

Formato de cada padrão, tal como vem no JSON:
    {"vulnerability": "DOM XSS",
     "sources":    ["document.URL", ...],
     "sanitizers": ["DOMPurify.sanitize", ...],
     "sinks":      ["document.write", {"name": "setAttribute", "args": [1]}],
     "implicit":   "yes"}

Usada por eval_expr.py e eval_stmt.py através de:
    pattern_names(), sources_matching(nome), sanitizers_matching(nome),
    sinks_matching(nome), is_implicit(padrao)
"""

import json


def casa(nome_completo, nome_padrao):
    """True se nome_padrao aparece em nome_completo como sequência de
    segmentos inteiros. Ex.: "document.write" casa com "window.document.write",
    mas não com "w.write" nem com "write"."""
    completo = nome_completo.split(".")   # "a.b.c" -> ["a", "b", "c"]
    procura = nome_padrao.split(".")
    n = len(procura)
    # experimenta cada posição onde a sequência pode começar
    for i in range(len(completo) - n + 1):
        if completo[i:i + n] == procura:
            return True
    return False


class Policy:
    def __init__(self, padroes):
        """`padroes` é a LISTA de padrões lida do JSON (cada um um dicionário).
        Guarda-os por nome; o enunciado garante que os nomes são únicos."""
        self.padroes = {}                         # nome do padrão -> dicionário
        for p in padroes:
            self.padroes[p["vulnerability"]] = p

    @classmethod
    def from_file(cls, caminho):
        """Cria a Policy a partir do ficheiro JSON de padrões."""
        with open(caminho) as f:
            return cls(json.load(f))

    def pattern_names(self):
        """Os nomes de todos os padrões, ex.: ["A", "B"]."""
        return list(self.padroes)

    def sources_matching(self, nome_completo):
        """{padrão: [fontes do padrão que casam com nome_completo]}.
        Só aparecem os padrões em que algum nome casou."""
        return self._casam("sources", nome_completo)

    def sanitizers_matching(self, nome_completo):
        """{padrão: [sanitizadores do padrão que casam com nome_completo]}."""
        return self._casam("sanitizers", nome_completo)

    def sinks_matching(self, nome_completo):
        """{padrão: [(nome_do_sink, args)]}.
        Um sink no JSON é uma string ("document.write": todos os argumentos
        são sensíveis -> args = None) ou um objeto {"name": ..., "args": [...]}
        (só essas posições, contadas a partir de 0, são sensíveis)."""
        r = {}
        for padrao, p in self.padroes.items():
            encontrados = []
            for sink in p.get("sinks", []):
                if isinstance(sink, str):
                    nome, args = sink, None
                else:
                    nome, args = sink["name"], list(sink["args"])
                if casa(nome_completo, nome):
                    encontrados.append((nome, args))
            if encontrados:
                r[padrao] = encontrados
        return r

    def is_implicit(self, padrao):
        """True se o padrão quer os fluxos implícitos ("implicit": "yes")."""
        return self.padroes[padrao].get("implicit") == "yes"

    def _casam(self, tipo, nome_completo):
        """Para "sources" ou "sanitizers": {padrão: [nomes do padrão que casam]}."""
        r = {}
        for padrao, p in self.padroes.items():
            nomes = [n for n in p.get(tipo, []) if casa(nome_completo, n)]
            if nomes:
                r[padrao] = nomes
        return r
