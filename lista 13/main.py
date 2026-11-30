P_MOD = 17
A_CURVA = B_CURVA = 2
G = (5, 1)

def na_curva(ponto):
    if ponto is None:
        return True
    x, y = ponto
    return (y*y - (x*x*x + A_CURVA*x + B_CURVA)) % P_MOD == 0

def inverso(x):
    return pow(x % P_MOD, -1, P_MOD)

def somar(p, q):
    if p is None:
        return q
    if q is None:
        return p
    xp, yp = p
    xq, yq = q
    if xp == xq and (yp + yq) % P_MOD == 0:
        return None
    if p == q:
        lam = (3*xp*xp + A_CURVA)*inverso(2*yp) % P_MOD
    else:
        lam = (yq-yp)*inverso(xq-xp) % P_MOD
    xr = (lam*lam-xp-xq) % P_MOD
    yr = (lam*(xp-xr)-yp) % P_MOD
    return xr, yr

def multiplicar(k, ponto):
    if k < 0:
        raise ValueError("Use k não negativo")
    resultado, atual = None, ponto
    while k > 0:
        if k % 2 == 1:
            resultado = somar(resultado, atual)
        atual = somar(atual, atual)
        k //= 2
    return resultado

assert na_curva(G)
assert inverso(2) == 9
assert somar(G, None) == G
assert somar(G, (5, 16)) is None
assert somar(G, G) == (6, 3)
assert somar(G, (6, 3)) == (10, 6)
assert multiplicar(5, G) == (9, 16)
assert multiplicar(0, G) is None
assert multiplicar(1, G) == G
assert multiplicar(19, G) is None
assert multiplicar(20, G) == G
print("Testes básicos: OK")
for k in range(1, 20):
    ponto = multiplicar(k, G)
    assert na_curva(ponto)
    assert (ponto is None) == (k == 19)
    print(f"{k}G = {ponto}")
for a in range(1, 19):
    for b in range(1, 19):
        A, B = multiplicar(a, G), multiplicar(b, G)
        assert multiplicar(a, B) == multiplicar(b, A)
A, B = multiplicar(2, G), multiplicar(3, G)
assert multiplicar(2, B) == multiplicar(3, A) == (16, 13)
print("A =", A, "| B =", B)
print("Segredo:", multiplicar(2, B))
print("324 pares de privadas: OK")
# Previsão: trocar a privada de Bob para 4 produz 8G.
assert multiplicar(2, multiplicar(4, G)) == (13, 7)
assert multiplicar(4, A) == (13, 7)
print("Entrada alterada: segredo =", multiplicar(4, A))
for k in range(1, 19):
    if multiplicar(k, G) == B:
        print("Privada recuperada:", k)
        break
