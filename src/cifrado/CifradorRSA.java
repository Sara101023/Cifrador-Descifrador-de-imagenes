package cifrado;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.stream.IntStream;

/**
 * RSA (criptografía ASIMÉTRICA): hay una llave pública (n, e) para cifrar
 * y una llave privada (n, d) para descifrar.
 *
 * Generación de llaves:
 *   1. Elegir dos primos grandes p y q (se prueban con Miller-Rabin).
 *   2. n = p·q                      (módulo, es público)
 *   3. φ(n) = (p-1)(q-1)            (función de Euler, es secreta)
 *   4. e = 65537, con mcd(e, φ(n)) = 1
 *   5. d = e^-1 mod φ(n)            (algoritmo extendido de Euclides)
 *
 * Cifrar:     c = m^e mod n
 * Descifrar:  m = c^d mod n
 *
 * Funciona porque  m^(e·d) ≡ m (mod n)  gracias al teorema de Euler.
 * Su seguridad se basa en que factorizar n para obtener p y q es muy difícil.
 *
 * Para una imagen: los bytes se cortan en bloques de (k-1) bytes, donde k es
 * el tamaño de n en bytes. Así cada bloque m cumple m < n. Cada bloque
 * cifrado ocupa k bytes, por eso el resultado es un poco MÁS GRANDE que la
 * imagen original.
 *
 * NOTA: es RSA "de libro de texto" (sin relleno OAEP): igual que ECB, dos
 * bloques iguales dan el mismo cifrado. En la práctica RSA no se usa para
 * cifrar datos grandes, sino para cifrar una llave simétrica (ej. de AES).
 */
public final class CifradorRSA {

    public static final BigInteger E_ESTANDAR = BigInteger.valueOf(65537);
    private static final int RONDAS_MILLER_RABIN = 40;
    private static final int[] PRIMOS_PEQUENOS = {
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97
    };

    private CifradorRSA() {}

    /** Par de llaves RSA. p y q pueden ser null si solo se conoce (n, e, d). */
    public record Llaves(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q) {

        public int bits() {
            return n.bitLength();
        }

        /** k = tamaño de n en bytes. */
        public int bytesModulo() {
            return (n.bitLength() + 7) / 8;
        }

        public boolean tieneFactores() {
            return p != null && q != null && p.multiply(q).equals(n);
        }
    }

    // ================================================================ generación
    public static Llaves generar(int bits, SecureRandom rnd) {
        if (bits < 64) throw new IllegalArgumentException("El tamaño mínimo de llave RSA es 64 bits.");
        while (true) {
            BigInteger p = primoAleatorio(bits / 2, rnd);
            BigInteger q = primoAleatorio(bits - bits / 2, rnd);
            if (p.equals(q)) continue;
            BigInteger n = p.multiply(q);
            if (n.bitLength() != bits) continue;
            BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
            if (!mcd(E_ESTANDAR, phi).equals(BigInteger.ONE)) continue;
            BigInteger d = inversoModular(E_ESTANDAR, phi);
            return new Llaves(n, E_ESTANDAR, d, p, q);
        }
    }

    /** Genera un primo aleatorio de exactamente 'bits' bits. */
    static BigInteger primoAleatorio(int bits, SecureRandom rnd) {
        while (true) {
            // Se fijan los 2 bits más altos (para que p·q tenga el tamaño completo) y el bit 0 (impar)
            BigInteger candidato = new BigInteger(bits, rnd).setBit(bits - 1).setBit(bits - 2).setBit(0);
            if (divisiblePorPrimoPequeno(candidato)) continue;
            if (esProbablePrimo(candidato, RONDAS_MILLER_RABIN, rnd)) return candidato;
        }
    }

    private static boolean divisiblePorPrimoPequeno(BigInteger n) {
        for (int p : PRIMOS_PEQUENOS) {
            BigInteger bp = BigInteger.valueOf(p);
            if (n.equals(bp)) return false;
            if (n.mod(bp).signum() == 0) return true;
        }
        return false;
    }

    /**
     * Prueba de primalidad de Miller-Rabin.
     * Se escribe n-1 = 2^s · r con r impar. Para una base 'a' al azar:
     * si a^r ≢ 1 y a^(2^j·r) ≢ -1 para todo j < s, entonces n es COMPUESTO.
     * Si pasa 40 rondas, la probabilidad de que sea compuesto es < 4^-40.
     */
    public static boolean esProbablePrimo(BigInteger n, int rondas, SecureRandom rnd) {
        BigInteger dos = BigInteger.TWO;
        if (n.compareTo(dos) < 0) return false;
        if (n.equals(dos) || n.equals(BigInteger.valueOf(3))) return true;
        if (!n.testBit(0)) return false;

        BigInteger nMenos1 = n.subtract(BigInteger.ONE);
        int s = nMenos1.getLowestSetBit();
        BigInteger r = nMenos1.shiftRight(s);

        for (int i = 0; i < rondas; i++) {
            BigInteger a;
            do {
                a = new BigInteger(n.bitLength(), rnd);
            } while (a.compareTo(dos) < 0 || a.compareTo(nMenos1) >= 0);

            BigInteger x = a.modPow(r, n);
            if (x.equals(BigInteger.ONE) || x.equals(nMenos1)) continue;
            boolean posiblePrimo = false;
            for (int j = 1; j < s; j++) {
                x = x.multiply(x).mod(n);
                if (x.equals(nMenos1)) { posiblePrimo = true; break; }
            }
            if (!posiblePrimo) return false;
        }
        return true;
    }

    /** Máximo común divisor (algoritmo de Euclides). */
    public static BigInteger mcd(BigInteger a, BigInteger b) {
        while (b.signum() != 0) {
            BigInteger t = a.mod(b);
            a = b;
            b = t;
        }
        return a.abs();
    }

    /**
     * Inverso modular con el algoritmo EXTENDIDO de Euclides:
     * encuentra x tal que a·x ≡ 1 (mod m).
     */
    public static BigInteger inversoModular(BigInteger a, BigInteger m) {
        BigInteger rViejo = a, r = m;
        BigInteger sViejo = BigInteger.ONE, s = BigInteger.ZERO;
        while (r.signum() != 0) {
            BigInteger cociente = rViejo.divide(r);
            BigInteger t = rViejo.subtract(cociente.multiply(r)); rViejo = r; r = t;
            t = sViejo.subtract(cociente.multiply(s)); sViejo = s; s = t;
        }
        if (!rViejo.equals(BigInteger.ONE)) {
            throw new ArithmeticException(a + " no tiene inverso módulo " + m);
        }
        return sViejo.mod(m);
    }

    /** Comprueba que (n, e, d) funcionan juntos: (m^e)^d mod n == m. */
    public static void validar(Llaves k, boolean necesitaPrivada) {
        if (k.n() == null || k.e() == null) throw new IllegalArgumentException("Faltan n o e (llave pública).");
        if (k.n().bitLength() < 64) throw new IllegalArgumentException("n es demasiado pequeño (mínimo 64 bits).");
        if (k.e().compareTo(BigInteger.ONE) <= 0 || k.e().compareTo(k.n()) >= 0)
            throw new IllegalArgumentException("e debe cumplir 1 < e < n.");
        if (!necesitaPrivada) return;
        if (k.d() == null) throw new IllegalArgumentException("Falta d (llave privada) para descifrar.");
        BigInteger[] pruebas = {BigInteger.TWO, BigInteger.valueOf(123456789), k.n().subtract(BigInteger.TWO)};
        for (BigInteger m : pruebas) {
            m = m.mod(k.n());
            if (!m.modPow(k.e(), k.n()).modPow(k.d(), k.n()).equals(m)) {
                throw new IllegalArgumentException("La llave privada d no corresponde a la pública (n, e).");
            }
        }
    }

    // ================================================================ cifrar / descifrar
    /** Cifra los datos. Bloques de (k-1) bytes -> bloques de k bytes. */
    public static byte[] cifrar(byte[] datos, Llaves k) {
        int tamCifrado = k.bytesModulo();
        int tamClaro = tamCifrado - 1;
        int bloques = (datos.length + tamClaro - 1) / tamClaro;
        byte[] salida = new byte[bloques * tamCifrado];
        // Los bloques son independientes, así que se procesan en paralelo (varios núcleos)
        IntStream.range(0, bloques).parallel().forEach(i -> {
            int off = i * tamClaro;
            int len = Math.min(tamClaro, datos.length - off);
            BigInteger m = new BigInteger(1, datos, off, len);
            BigInteger c = m.modPow(k.e(), k.n());                 // c = m^e mod n
            escribirAjustado(c, salida, i * tamCifrado, tamCifrado);
        });
        return salida;
    }

    /** Descifra. longitudOriginal indica cuántos bytes tenía la imagen. */
    public static byte[] descifrar(byte[] cifrado, int longitudOriginal, Llaves k) {
        int tamCifrado = k.bytesModulo();
        int tamClaro = tamCifrado - 1;
        if (cifrado.length % tamCifrado != 0) {
            throw new IllegalArgumentException("Los datos cifrados no corresponden al tamaño de esta llave RSA ("
                + k.bits() + " bits). ¿Es la llave correcta?");
        }
        int bloques = cifrado.length / tamCifrado;
        byte[] salida = new byte[longitudOriginal];
        boolean crt = k.tieneFactores();
        BigInteger dp = null, dq = null, qInv = null;
        if (crt) {
            dp = k.d().mod(k.p().subtract(BigInteger.ONE));
            dq = k.d().mod(k.q().subtract(BigInteger.ONE));
            qInv = inversoModular(k.q(), k.p());
        }
        final BigInteger fdp = dp, fdq = dq, fqInv = qInv;
        IntStream.range(0, bloques).parallel().forEach(i -> {
            int off = i * tamClaro;
            if (off >= longitudOriginal) return;
            int len = Math.min(tamClaro, longitudOriginal - off);
            BigInteger c = new BigInteger(1, cifrado, i * tamCifrado, tamCifrado);
            BigInteger m = crt ? descifrarCRT(c, k, fdp, fdq, fqInv)
                               : c.modPow(k.d(), k.n());        // m = c^d mod n
            escribirAjustado(m, salida, off, len);
        });
        return salida;
    }

    /**
     * Descifrado con el Teorema Chino del Residuo (≈4 veces más rápido):
     * se calcula m mod p y m mod q por separado (exponentes más pequeños)
     * y se combinan:  m = m2 + q·(qInv·(m1 - m2) mod p).
     */
    private static BigInteger descifrarCRT(BigInteger c, Llaves k, BigInteger dp, BigInteger dq, BigInteger qInv) {
        BigInteger m1 = c.modPow(dp, k.p());
        BigInteger m2 = c.modPow(dq, k.q());
        BigInteger h = qInv.multiply(m1.subtract(m2)).mod(k.p());
        return m2.add(h.multiply(k.q()));
    }

    /** Escribe el número en 'len' bytes, alineado a la derecha y rellenando con ceros a la izquierda. */
    private static void escribirAjustado(BigInteger v, byte[] destino, int off, int len) {
        byte[] b = v.toByteArray();                // puede traer un 0 extra de signo
        int copiar = Math.min(len, b.length);
        System.arraycopy(b, b.length - copiar, destino, off + len - copiar, copiar);
    }
}
