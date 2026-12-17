"""MultiLabelling: o "estado" da análise. Mapa variável -> MultiLabel.

Só existem entradas para as variáveis que já foram atribuídas.
Uma variável sem entrada é uma variável ainda não instanciada.
"""


class MultiLabelling:
    def __init__(self):
        self.map = {}  # nome da variável -> MultiLabel
        self.maybe = set()  #variáveis do mapa que pode não ter sido atribuídas 

    def get(self, name):
        """Devolve o MultiLabel da variável, ou None se ainda não foi atribuída."""
        return self.map.get(name)

    def set(self, name, multilabel):
        """Atribui o MultiLabel à variável, SUBSTITUINDO o que lá estava.
        Guarda uma cópia, para a variável não ficar ligada ao objeto que recebeu."""
        self.map[name] = multilabel.copy()
        self.maybe.discard(name)

    def copy(self):
        """Devolve um MultiLabelling NOVO, completamente independente
        (cópia profunda: até os MultiLabels lá dentro são cópias)."""
        r = MultiLabelling()
        r.maybe = set(self.maybe)
        for n, m in self.map.items():
            r.map[n] = m.copy()
        return r

    def combine(self, other):
        """Devolve um MultiLabelling NOVO com a união, variável a variável
        (usado para juntar os dois ramos de um if). Nenhum dos dois muda."""
        r = self.copy()
        r.maybe = self.maybe | other.maybe | (set(self.map) ^ set(other.map))
        for n, m in other.map.items():
            if n in r.map:
                r.map[n] = r.map[n].combine(m)
            else:
                r.map[n] = m.copy()
        return r

    def may_be_uninstantiated(self, name):
        """True se a variável pode ainda não ter sido atribuída
        (nunca foi, ou só foi atribuída num dos ramos)."""
        return name not in self.map or name in self.maybe