# Cifrado de imágenes: Hill, DES, AES y RSA

Aplicación de escritorio en **Java 21** con interfaz **Swing**. Cifra y descifra imágenes con criptografía clásica (Hill), simétrica (DES, AES) y asimétrica (RSA). Los cifradores de bloque usan los modos **ECB, CBC y CFB**. Al final se verifica con **SHA-256** que la imagen recuperada es idéntica a la original.

Los cuatro algoritmos y los tres modos están **implementados desde cero**. Java solo se usa para leer imágenes, calcular SHA-256 y hacer operaciones con números grandes (`BigInteger`).

## Cómo ejecutarlo

Requiere el **JDK 21 o superior**.

| Script | Qué hace |
|---|---|
| `ejecutar.bat` | Compila y abre el programa |
| `probar.bat` | Ejecuta las 54 pruebas automáticas del motor |
| `compilar.bat` | Solo compila (en la carpeta `out`) |

También se puede hacer a mano:
```
javac --release 21 -encoding UTF-8 -d out src/*/*.java
java -cp out interfaz.VentanaPrincipal
```

## Uso paso a paso

1. **Carga de archivos:** *Abrir imagen…* (BMP, PNG, JPG, JPEG). También se puede arrastrar el archivo a la ventana. Aparecen la imagen, sus dimensiones, el tamaño del archivo en bytes y su SHA-256. *Ver componentes RGB…* muestra la tabla con los valores R, G, B de cada píxel. Al pasar el mouse sobre una imagen, la barra inferior muestra el RGB del píxel.
2. **Configuración:** elige el algoritmo, el modo (ECB, CBC o CFB; RSA no usa modo) y el tamaño (AES 128/192/256, Hill n×n, RSA 512/1024/2048 bits).
3. **Generación de llaves:** *Generar llave* / *Generar IV* / *Generar matriz* / *Generar llaves RSA*. Junto a cada campo aparece en verde o rojo si la llave es válida. También se pueden escribir a mano, en hexadecimal o como texto, y guardarlas o cargarlas desde un archivo `.llave`.
4. **Cifrado y descifrado:**
   - *Cifrar*: el centro muestra los datos cifrados como imagen.
   - *Exportar datos cifrados (.cif)…*: guarda los datos cifrados.
   - *Descifrar*: recupera la imagen y compara su SHA-256 con el de la original (verde = idéntica).
   - *Guardar imagen recuperada…*: la guarda en PNG o BMP.
   - *Mostrar mapa de diferencias*: marca en rojo los píxeles distintos.

Para descifrar en otra sesión, abre el `.cif` (se configuran solos el algoritmo, el modo y el IV), carga la llave y pulsa *Descifrar*.

## Cómo cumple los requerimientos

| Requerimiento | Dónde |
|---|---|
| Seleccionar y leer BMP, PNG, JPG, JPEG | `imagen/ImagenUtil.leer` |
| Visualizar la imagen original | Panel izquierdo |
| Dimensiones y tamaño del archivo en bytes | Panel de información |
| Componentes RGB de cada píxel | *Ver componentes RGB…* y la barra inferior |
| Convertir la imagen en una secuencia de bytes | `ImagenUtil.aBytes` (R G B R G B …) |
| Exportar los datos cifrados | Archivo `.cif` (`imagen/ArchivoCifrado`) |
| Guardar la imagen recuperada | *Guardar imagen recuperada…* (PNG/BMP) |
| Hill, DES, AES y RSA | `cifrado/CifradorHill`, `CifradorDES`, `CifradorAES`, `CifradorRSA` |
| ECB, CBC y CFB para Hill y los simétricos | `cifrado/ModosOperacion` |
| Generación y validación de llaves | `cifrado/GeneradorLlaves` e indicadores en la interfaz |
| Módulos: carga, configuración, llaves, cifrado y descifrado | Secciones 1 a 4 de la ventana |
| Validación con SHA-256 | `util/Hash` y la barra de verificación verde o roja |
| Java 21 | Se compila con `--release 21` |

## Estructura

```
src/
  cifrado/   CifradorBloque (interfaz), CifradorAES, CifradorDES, CifradorHill,
             CifradorRSA, ModosOperacion, GeneradorLlaves
  motor/     MotorCriptografico: une algoritmo + modo + llave (lo usa la interfaz)
  imagen/    ImagenUtil (imagen <-> bytes), ArchivoCifrado (formato .cif)
  util/      Hash (SHA-256), Hex
  interfaz/  VentanaPrincipal, PanelImagen, DialogoPixeles
  pruebas/   PruebasMotor (54 pruebas)
```

## Decisiones técnicas

- **Se cifran los bytes RGB de los píxeles, no el archivo.** Así el resultado se puede ver como imagen y se nota la diferencia entre modos (en ECB se sigue viendo la figura).
- **El SHA-256 se calcula sobre la secuencia RGB.** No se calcula sobre el archivo porque PNG y JPG se comprimen: guardar la misma imagen dos veces puede dar archivos con bytes distintos aunque los píxeles sean idénticos. Lo que se compara es el contenido real de la imagen. El SHA-256 original se guarda dentro del `.cif`, así que la verificación funciona aunque no se tenga la imagen original abierta.
- **La imagen recuperada se guarda en PNG o BMP, nunca en JPG.** JPG tiene pérdida: cambia los píxeles y el SHA-256 dejaría de coincidir.
- **El `.cif` no contiene la llave.** Guarda el algoritmo, el modo, las dimensiones, el IV (que no es secreto), el SHA-256 original y los datos cifrados.
- **Último bloque incompleto:** en ECB y CBC, los bytes que no llenan un bloque quedan sin cifrar (como mucho 15 bytes = 5 píxeles), para que la imagen no cambie de tamaño. CFB funciona como cifrado de flujo y cifra todos los bytes.
- **RSA produce más datos:** cada bloque de k−1 bytes se convierte en uno de k bytes (k = tamaño de n). Por eso la visualización muestra solo los primeros bytes y el `.cif` guarda todos.

## Verificación (`probar.bat`)

- AES-128/192/256 coinciden con los vectores de **FIPS-197**. DES coincide con el vector clásico `133457799BBCDFF1`.
- ECB, CBC y CFB dan **exactamente los mismos bytes** que la implementación de Java (`javax.crypto`) para AES y DES.
- Hill: K·K⁻¹ = I (mod 256) de 2×2 a 8×8.
- RSA: e·d ≡ 1 mod φ(n). El primer bloque cifrado coincide con el de Java. Miller-Rabin coincide con `isProbablePrime`.
- Motor completo con todas las combinaciones: cifrar → `.cif` → descifrar → **SHA-256 idéntico**. Con otra llave **no** se recupera.

## Análisis de los algoritmos

| | Hill | DES | AES | RSA |
|---|---|---|---|---|
| Tipo | Clásico (simétrico) | Simétrico, bloque | Simétrico, bloque | Asimétrico |
| Año | 1929 | 1977 | 2001 | 1977 |
| Bloque | n bytes | 8 bytes | 16 bytes | k−1 → k bytes |
| Llave | Matriz n×n | 56 bits (+8 de paridad) | 128/192/256 bits | n de 512 a 2048 bits |
| Estructura | Multiplicación de matrices mod 256 | Red de Feistel, 16 rondas | Red de sustitución-permutación, 10/12/14 rondas | Exponenciación modular |
| Base matemática | Álgebra lineal, det impar ⇒ invertible mod 256 | S-boxes (no lineales), permutaciones | Campo finito GF(2⁸) | Teorema de Euler, factorizar n es difícil |
| Ventajas | Muy simple, difunde varios bytes a la vez | Muy estudiado, la misma estructura cifra y descifra | Rápido y seguro, estándar actual | No hay que compartir la llave secreta |
| Limitaciones | Es lineal: se rompe con texto plano conocido (n² ecuaciones) | Llave de 56 bits: cae por fuerza bruta; tiene llaves débiles | Si la llave se compromete, todo se compromete | Lento; sin relleno OAEP es determinista |
| Seguridad hoy | Ninguna | Insegura | Segura | Segura con ≥ 2048 bits y OAEP |

| Modo | IV | Bloques iguales → | Errores | Paralelizable |
|---|---|---|---|---|
| ECB | No | **Cifrados iguales** (se ve la figura) | Afectan un bloque | Cifrar y descifrar |
| CBC | Sí | Distintos | Afectan dos bloques | Solo descifrar |
| CFB | Sí | Distintos | Afectan dos bloques | Solo descifrar |

![comparación](imagenes/comparacion_modos.png)

En la imagen: original, AES-ECB, AES-CBC y AES-CFB. Con Hill en ECB la figura se ve todavía más, porque es lineal. RSA "de libro de texto" también deja ver patrones: es determinista, igual que ECB.
