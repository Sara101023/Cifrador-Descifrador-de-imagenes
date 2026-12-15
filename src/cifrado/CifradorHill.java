package cifrado;

/**
 * Cifrado de Hill adaptado a bytes (aritmética módulo 256).
 *
 * Cada bloque de n bytes se trata como un vector P (columna) y se cifra:
 *      C = K · P  (mod 256)
 * y se descifra con la matriz inversa:
 *      P = K^-1 · C  (mod 256)
 *
 * La matriz K (n x n) es invertible módulo 256 si y solo si su
 * determinante es IMPAR (porque 256 = 2^8, y un número es invertible
 * mod 256 cuando no comparte factores con 256, o sea, cuando es impar).
 */
public class CifradorHill implements CifradorBloque {

    private static final int MOD = 256;

    private final int n;
    private final int[][] clave;
    private final int[][] inversa;

    public CifradorHill(int[][] matriz) {
        n = matriz.length;
        if (n < 2) {
            throw new IllegalArgumentException("La matriz de Hill debe ser de al menos 2x2.");
        }
        clave = new int[n][n];
        for (int i = 0; i < n; i++) {
            if (matriz[i].length != n) {
                throw new IllegalArgumentException("La matriz de Hill debe ser cuadrada (n x n).");
            }
            for (int j = 0; j < n; j++) {
                clave[i][j] = Math.floorMod(matriz[i][j], MOD);
            }
        }
        inversa = invertirMod256(clave);
    }

    /**
     * Convierte texto a matriz. Las filas se separan con ';' o salto de línea
     * y los números con espacios o comas. Ejemplo: "3 2; 5 7"
     */
    public static int[][] parsearMatriz(String texto) {
        String[] filas = texto.trim().split("[;\\r\\n]+");
        java.util.List<int[]> lista = new java.util.ArrayList<>();
        for (String fila : filas) {
            fila = fila.trim();
            if (fila.isEmpty()) continue;
            String[] nums = fila.split("[\\s,]+");
            int[] f = new int[nums.length];
            for (int j = 0; j < nums.length; j++) {
                try {
                    f[j] = Integer.parseInt(nums[j]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Valor no numérico en la matriz: '" + nums[j] + "'");
                }
            }
            lista.add(f);
        }
        if (lista.isEmpty()) {
            throw new IllegalArgumentException("La matriz de Hill está vacía.");
        }
        return lista.toArray(new int[0][]);
    }

    /**
     * Inversa de una matriz módulo 256 usando Gauss-Jordan.
     * En cada columna se busca un pivote IMPAR (invertible mod 256).
     * Si el determinante es impar, siempre existe ese pivote.
     */
    static int[][] invertirMod256(int[][] m) {
        int n = m.length;
        int[][] a = new int[n][2 * n];
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) a[i][j] = m[i][j];
            a[i][n + i] = 1;
        }
        for (int col = 0; col < n; col++) {
            int piv = -1;
            for (int f = col; f < n; f++) {
                if ((a[f][col] & 1) == 1) { piv = f; break; }
            }
            if (piv == -1) {
                throw new IllegalArgumentException(
                    "La matriz NO es invertible módulo 256 (su determinante es par). "
                    + "Elige una matriz con determinante impar, por ejemplo: 3 2; 5 7");
            }
            int[] tmp = a[piv]; a[piv] = a[col]; a[col] = tmp;

            int invPiv = inversoMod256(a[col][col]);
            for (int j = 0; j < 2 * n; j++) a[col][j] = (a[col][j] * invPiv) & 0xFF;

            for (int f = 0; f < n; f++) {
                if (f == col || a[f][col] == 0) continue;
                int factor = a[f][col];
                for (int j = 0; j < 2 * n; j++) {
                    a[f][j] = Math.floorMod(a[f][j] - factor * a[col][j], MOD);
                }
            }
        }
        int[][] inv = new int[n][n];
        for (int i = 0; i < n; i++) {
            System.arraycopy(a[i], n, inv[i], 0, n);
        }
        return inv;
    }

    /**
     * Determinante exacto (entero) de la matriz, con el algoritmo de Bareiss
     * (eliminación sin fracciones). Se usa BigInteger para que no se desborde.
     */
    public static java.math.BigInteger determinante(int[][] m) {
        int n = m.length;
        java.math.BigInteger[][] a = new java.math.BigInteger[n][n];
        for (int i = 0; i < n; i++)
            for (int j = 0; j < n; j++)
                a[i][j] = java.math.BigInteger.valueOf(m[i][j]);
        java.math.BigInteger anterior = java.math.BigInteger.ONE;
        int signo = 1;
        for (int k = 0; k < n - 1; k++) {
            if (a[k][k].signum() == 0) {
                int f = k + 1;
                while (f < n && a[f][k].signum() == 0) f++;
                if (f == n) return java.math.BigInteger.ZERO;
                java.math.BigInteger[] t = a[f]; a[f] = a[k]; a[k] = t;
                signo = -signo;
            }
            for (int i = k + 1; i < n; i++)
                for (int j = k + 1; j < n; j++)
                    a[i][j] = a[i][j].multiply(a[k][k]).subtract(a[i][k].multiply(a[k][j])).divide(anterior);
            anterior = a[k][k];
        }
        return signo == 1 ? a[n - 1][n - 1] : a[n - 1][n - 1].negate();
    }

    /** Representa la matriz como texto, una fila por línea. */
    public static String aTexto(int[][] m) {
        StringBuilder sb = new StringBuilder();
        for (int[] fila : m) {
            for (int j = 0; j < fila.length; j++) {
                if (j > 0) sb.append(' ');
                sb.append(String.format("%3d", fila[j]));
            }
            sb.append('\n');
        }
        return sb.toString().stripTrailing();
    }

    /** Inverso multiplicativo de un número impar módulo 256. */
    private static int inversoMod256(int x) {
        x &= 0xFF;
        for (int y = 1; y < MOD; y += 2) {
            if (((x * y) & 0xFF) == 1) return y;
        }
        throw new IllegalArgumentException(x + " no tiene inverso módulo 256.");
    }

    /** Multiplica matriz · vector-bloque (mod 256). */
    private static void multiplicar(int[][] mat, byte[] entrada, int inOff, byte[] salida, int outOff) {
        int n = mat.length;
        int[] r = new int[n]; // copia temporal (por si entrada y salida son el mismo arreglo)
        for (int i = 0; i < n; i++) {
            int suma = 0;
            for (int j = 0; j < n; j++) {
                suma += mat[i][j] * (entrada[inOff + j] & 0xFF);
            }
            r[i] = suma & 0xFF; // & 0xFF equivale a mod 256
        }
        for (int i = 0; i < n; i++) salida[outOff + i] = (byte) r[i];
    }

    @Override
    public int tamanoBloque() {
        return n;
    }

    @Override
    public void cifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff) {
        multiplicar(clave, entrada, inOff, salida, outOff);
    }

    @Override
    public void descifrarBloque(byte[] entrada, int inOff, byte[] salida, int outOff) {
        multiplicar(inversa, entrada, inOff, salida, outOff);
    }

    @Override
    public String nombre() {
        return "Hill " + n + "x" + n;
    }

    public int[][] getInversa() {
        return inversa;
    }
}
