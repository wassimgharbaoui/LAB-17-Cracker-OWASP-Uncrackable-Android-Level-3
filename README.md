# OWASP UnCrackable Android Level 3 — Writeup Complet

**Auteur** : Wassim Gharbaoui  
**Catégorie** : Reverse Engineering / Sécurité Mobile  
**Plateforme** : Android (ARM64)  
**Difficulté** : Avancée  

---

## Vue d'ensemble

Ce writeup documente la résolution complète du challenge **OWASP UnCrackable Android Level 3**, un exercice de reverse engineering mobile qui combine des protections multicouches : détection de root en Java, vérification d'intégrité CRC-32, et surveillance native anti-instrumentation via des threads POSIX. L'objectif final est d'extraire une clé secrète encodée dans la librairie native `libfoo.so`.

---

## Table des Matières

1. [Mise en place de l'environnement](#1-mise-en-place-de-lenvironnement)
2. [Reconnaissance et analyse statique](#2-reconnaissance-et-analyse-statique)
3. [Contournement des protections Java](#3-contournement-des-protections-java)
4. [Analyse et patch de la librairie native](#4-analyse-et-patch-de-la-librairie-native)
5. [Extraction et déchiffrement du secret](#5-extraction-et-déchiffrement-du-secret)
6. [Discussion technique](#6-discussion-technique)
7. [Recommandations défensives](#7-recommandations-défensives)
8. [Références](#8-références)

---

## 1. Mise en place de l'environnement

La première étape consiste à vérifier que tous les outils nécessaires sont installés et opérationnels.

### Outils requis

| Outil | Rôle |
|-------|------|
| `adb` | Communication avec l'émulateur Android |
| `apktool` | Désassemblage/Recompilation d'APK |
| `JADX-GUI` | Décompilation bytecode → Java |
| `Ghidra` | Analyse du binaire natif ARM64 |
| `Frida` | Instrumentation dynamique |
| `Python 3` | Script de déchiffrement XOR |

<img width="746" height="215" alt="Screenshot 2026-05-05 144343" src="https://github.com/user-attachments/assets/ef8b04ca-867c-48d4-9a60-7cda6d462608" />

**Figure 1** — Vérification de la présence et des versions des outils (`adb`, `apktool`, `python3`).

<img width="352" height="69" alt="Screenshot 2026-05-05 144349" src="https://github.com/user-attachments/assets/6e38447a-a09d-43b6-8bda-2c5739041348" />

**Figure 2** — La commande `adb devices` confirme la connexion à l'émulateur Android ARM64.

### Premier lancement de l'application

<img width="473" height="201" alt="Screenshot 2026-05-05 144358" src="https://github.com/user-attachments/assets/b342d684-b318-45af-9da5-a32e91b14233" />

**Figure 3** — Résultat du premier lancement : l'application détecte immédiatement l'environnement rooté et affiche `"Rooting or tampering detected"` avant de se fermer automatiquement.

---

## 2. Reconnaissance et analyse statique

### Décompilation avec JADX-GUI

L'ouverture de l'APK dans JADX-GUI permet d'inspecter le bytecode Dalvik converti en Java lisible. La classe `MainActivity` révèle la logique défensive centrale de l'application.

**Flux d'exécution défensif identifié :**

```
onCreate()
  ├── RootDetection.checkRoot1()  → détecte les binaires suspects (su, busybox)
  ├── RootDetection.checkRoot2()  → vérifie les propriétés système
  ├── RootDetection.checkRoot3()  → inspecte les tags de build
  └── Si positif → showDialog() → System.exit(0)
```

<img width="723" height="480" alt="Screenshot 2026-05-05 144405" src="https://github.com/user-attachments/assets/7788d7ee-8237-4133-b522-19c7bb4eb4eb" />

**Figure 4** — Vue JADX montrant l'arborescence du package et les appels séquentiels aux vérifications root.

### Chargement de la librairie native

Un bloc statique charge explicitement `libfoo.so` :

```java
static {
    System.loadLibrary("foo");
}
```

Ce point est crucial : la logique de validation du secret et les contre-mesures avancées résident dans le code natif C/C++, inaccessible directement depuis JADX.

<img width="716" height="219" alt="Screenshot 2026-05-05 144411" src="https://github.com/user-attachments/assets/4973cbe0-50c9-4ecf-a31d-db789d7dff1f" />

**Figure 5** — Identification du chargement natif dans JADX et localisation de `libfoo.so` dans `lib/arm64-v8a/`.

### Structure du binaire natif

<img width="671" height="507" alt="Screenshot 2026-05-05 144416" src="https://github.com/user-attachments/assets/4941b393-28a8-4471-86ac-dddbcfc7441a" />

**Figure 6** — L'éditeur hexadécimal de JADX confirme la signature ELF (`7F 45 4C 46`), typique d'un binaire compilé pour ARM64.

### Mécanisme de vérification d'intégrité

<img width="726" height="462" alt="Screenshot 2026-05-05 144422" src="https://github.com/user-attachments/assets/6f200b94-30ef-4c20-bc89-bf879f4fea09" />

**Figure 7** — La méthode `verifyLibs()` calcule un checksum **CRC-32** sur `libfoo.so`. Toute modification naïve du binaire sera détectée et fera échouer la validation.

> **Point clé :** Le CRC-32 est calculé côté Java, mais la valeur de référence est stockée dans le natif. Il faudra patcher le natif directement pour contourner ce contrôle.

---

## 3. Contournement des protections Java

### Désassemblage Smali avec Apktool

```bash
# Extraction complète du contenu de l'APK
apktool d UnCrackable-Level3.apk -o uncrackable3_src

# Structure générée :
# uncrackable3_src/
# ├── AndroidManifest.xml
# ├── smali/          ← bytecode Dalvik désassemblé
# ├── lib/            ← librairies natives
# └── res/            ← ressources
```

<img width="818" height="239" alt="Screenshot 2026-05-05 144429" src="https://github.com/user-attachments/assets/2e708cb7-0d80-4882-82fa-c7ff51575e1e" />

**Figure 8** — Exécution de `apktool d` et extraction complète de l'APK.

<img width="1029" height="595" alt="Screenshot 2026-05-05 144434" src="https://github.com/user-attachments/assets/e5165684-f813-4023-954b-8201f7908b6b" />

**Figure 9** — Exploration de l'arborescence générée, notamment les dossiers `smali/` et `lib/arm64-v8a/`.

### Découverte de la clé XOR

En parcourant le code décompilé, une constante sensible est trouvée en clair dans `MainActivity.java` :

```java
private static final String xor_key = "pizzapizzapizzapizzapizz";
```

<img width="1030" height="557" alt="Screenshot 2026-05-05 144440" src="https://github.com/user-attachments/assets/d048ab7a-7daf-4e83-b377-51a512164bbe" />

**Figure 10** — La clé XOR `"pizzapizzapizzapizzapizz"` exposée en clair dans le bytecode Java.

> Cette clé sera utilisée plus tard pour déchiffrer le secret stocké dans la mémoire native.

### Patch de la méthode showDialog()

Le fichier Smali ciblé est `smali/sg/vantagepoint/uncrackable3/MainActivity.smali`. La méthode `showDialog()` est neutralisée en insérant `return-void` en première instruction :

```smali
.method private showDialog(Ljava/lang/String;)V
    .locals 3

    # PATCH : retour immédiat sans exécuter le corps
    return-void

    # Code original ignoré (appel à AlertDialog + System.exit)
.end method
```

<img width="938" height="227" alt="Screenshot 2026-05-05 144453" src="https://github.com/user-attachments/assets/53420b86-8a7a-4126-a754-838c317a5b17" />

**Figure 11** — Code Smali original de la méthode `onCreate` avant toute modification.

<img width="442" height="89" alt="Screenshot 2026-05-05 144500" src="https://github.com/user-attachments/assets/6e752cec-cded-40a6-b709-fd61443ac082" />

**Figure 12** — Première approche de patch : insertion d'un `goto` conditionnel pour sauter l'appel à `showDialog()`.

<img width="969" height="651" alt="Screenshot 2026-05-05 144510" src="https://github.com/user-attachments/assets/f176fe18-ce9a-4236-a046-c2138e098c24" />

**Figure 13** — Examen de la méthode `showDialog()` : elle instancie un `AlertDialog` puis appelle `System.exit(0)`.

<img width="411" height="59" alt="Screenshot 2026-05-05 144515" src="https://github.com/user-attachments/assets/60789633-1243-447b-ab9f-16fb2b3bc3b3" />

**Figure 14** — Patch définitif avec `return-void` : la méthode retourne immédiatement sans afficher d'alerte.

### Recompilation, signature et installation

```bash
# Recompilation en APK
apktool b uncrackable3_src -o patched_v1.apk

# Création d'un keystore de développement
keytool -genkey -v \
  -keystore dev-keystore.jks \
  -keyalg RSA -keysize 2048 \
  -validity 10000 \
  -alias dev-key

# Signature de l'APK
apksigner sign --ks dev-keystore.jks patched_v1.apk

# Installation sur l'émulateur
adb install patched_v1.apk
```

<img width="742" height="118" alt="Screenshot 2026-05-05 144521" src="https://github.com/user-attachments/assets/9093a6ce-43ac-42e1-8470-df2b6bbdc852" />

**Figure 15** — Recompilation réussie de l'APK patché via `apktool b`.

<img width="961" height="25" alt="Screenshot 2026-05-05 144528" src="https://github.com/user-attachments/assets/67ec3746-3de1-4bbf-9d6f-758cd80c6991" />

**Figure 16** — Génération du keystore de test avec `keytool`.

<img width="537" height="138" alt="Screenshot 2026-05-05 144532" src="https://github.com/user-attachments/assets/57c72a5b-c12d-4ebe-be63-0b2c43d70e08" />

**Figure 17** — Signature de l'APK avec `apksigner`.

<img width="440" height="460" alt="Screenshot 2026-05-05 144542" src="https://github.com/user-attachments/assets/c5c4f0c9-13ab-49e1-8792-9b0fc55b109a" />

**Figure 18** — Résultat : l'application se lance normalement. Le bypass Java est opérationnel.

---

## 4. Analyse et patch de la librairie native

### Détection anti-instrumentation dans libfoo.so

Malgré le bypass Java, l'application plante si Frida est actif. La librairie native embarque un mécanisme de surveillance qui tourne en arrière-plan.

```bash
# Identification du processus cible
frida-ps -Uai | grep -i uncrackable
```

<img width="643" height="409" alt="Screenshot 2026-05-05 144552" src="https://github.com/user-attachments/assets/f2090544-c500-4f3b-9226-26cfa5cd530d" />

**Figure 19** — Frida liste les processus actifs sur l'émulateur pour identifier le PID de l'application cible.

### Analyse avec Ghidra

L'import de `libfoo.so` dans Ghidra permet d'analyser les fonctions natives désassemblées.

**Fonction `FUN_001037c0` — Détection Frida/Xposed :**

Cette fonction ouvre `/proc/self/maps` et recherche des chaînes caractéristiques des frameworks d'instrumentation : `"frida"`, `"xposed"`, `"gdb"`. Si une correspondance est trouvée, le processus est tué via `kill(getpid(), SIGKILL)`.

<img width="752" height="339" alt="Screenshot 2026-05-05 144603" src="https://github.com/user-attachments/assets/64892a2f-5ee2-434f-ad23-6a91a0558e80" />

**Figure 20** — Décompilation Ghidra de `FUN_001037c0` : lecture de `/proc/self/maps` et recherche de signatures d'instrumentation.

**Thread de surveillance persistant :**

<img width="943" height="534" alt="Screenshot 2026-05-05 144621" src="https://github.com/user-attachments/assets/7a39018b-ee8f-4b2a-b51a-9f3c68176442" />

**Figure 21** — La fonction de surveillance est lancée dans un thread séparé via `pthread_create`, garantissant une vérification continue tout au long de l'exécution.

### Patch binaire dans Ghidra

**Technique employée — Early Return Patch :**

En ARM64, l'instruction de retour est `RET` (encodée `C0 03 5F D6`). En l'injectant à l'offset de début de `FUN_001037c0`, le thread de surveillance se termine immédiatement sans scanner la mémoire.

```
Avant patch :  STP  X29, X30, [SP, #-0x10]!   ; prologue standard
Après patch :  RET                              ; retour immédiat
```

<img width="1039" height="550" alt="Screenshot 2026-05-05 144627" src="https://github.com/user-attachments/assets/8a711c00-e77f-4671-9532-91a4cc520163" />

**Figure 22** — Injection de l'instruction `RET` au début de la fonction de surveillance dans l'éditeur binaire de Ghidra.

<img width="566" height="324" alt="Screenshot 2026-05-05 144636" src="https://github.com/user-attachments/assets/24659c57-8477-4125-952b-f5804d558aae" />

**Figure 23** — Export du binaire `libfoo.so` modifié depuis Ghidra vers le système de fichiers local.

![Figure 24](images/24.png)
**Figure 24** — Remplacement du fichier `libfoo.so` original dans `lib/arm64-v8a/` par la version patchée.

---

## 5. Extraction et déchiffrement du secret

### Recompilation finale avec le binaire patché

```bash
# Recompilation incluant libfoo.so modifié
apktool b uncrackable3_src -o patched_final.apk

# Nouvelle signature
apksigner sign --ks dev-keystore.jks patched_final.apk

# Déploiement
adb install -r patched_final.apk
```

<img width="842" height="151" alt="Screenshot 2026-05-05 144644" src="https://github.com/user-attachments/assets/b6ca8303-9059-4f95-b409-01ae0b07ea15" />

**Figure 25** — Recompilation finale intégrant la librairie native patchée.

<img width="1148" height="46" alt="Screenshot 2026-05-05 144654" src="https://github.com/user-attachments/assets/74255f65-4c87-42cd-a0a1-fc2fe628d41c" />

**Figure 26** — Signature du build définitif.

<img width="1072" height="431" alt="Screenshot 2026-05-05 144705" src="https://github.com/user-attachments/assets/79bcd15d-cb9c-4991-bc94-08a6310f4e03" />

**Figure 27** — Installation sans erreur de l'APK entièrement désarmé.

### Rétro-ingénierie de l'algorithme de validation

La fonction `FUN_001012c0` dans `libfoo.so` est le cœur de la validation. Elle implémente un **Linear Congruential Generator (LCG)** pour obfusquer la construction du buffer secret en mémoire.

<img width="654" height="484" alt="Screenshot 2026-05-05 144713" src="https://github.com/user-attachments/assets/1f1b85e1-83aa-46b4-9d62-d46b451923e9" />

**Figure 28** — Décompilation Ghidra de `FUN_001012c0` : présence de plusieurs opérations LCG enchaînées pour fragmenter le secret.

### Identification du buffer secret

L'analyse du dump mémoire révèle un tableau de 24 octets construit dynamiquement, stocké en **Little-Endian** :

<img width="1075" height="170" alt="Screenshot 2026-05-05 144719" src="https://github.com/user-attachments/assets/c9e13154-70fe-4c16-b194-428a3a944b46" />

**Figure 29** — Constantes 64-bits identifiées dans le dump, fragments du secret encodé.

<img width="939" height="305" alt="Screenshot 2026-05-05 144725" src="https://github.com/user-attachments/assets/b588aa90-f441-4785-b362-e1f80bd5d9a6" />

**Figure 30** — Reconstruction manuelle du tableau en tenant compte du format Little-Endian ARM64.

### Déchiffrement XOR

```python
#!/usr/bin/env python3
# decode_secret.py — Wassim Gharbaoui

# 24 octets extraits depuis l'analyse mémoire (Ghidra)
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")

# Clé XOR identifiée dans MainActivity.java
xor_key = b"pizzapizzapizzapizzapizz"

# Opération XOR octet par octet
secret = bytes(a ^ b for a, b in zip(encoded, xor_key))

print(f"[+] Secret déchiffré : {secret.decode()}")
```

<img width="725" height="196" alt="Screenshot 2026-05-05 144731" src="https://github.com/user-attachments/assets/07f50b7d-9c4c-4ea1-a39a-28ddda499bb1" />

**Figure 31** — Script Python implémentant le déchiffrement XOR.

<img width="724" height="113" alt="Screenshot 2026-05-05 144736" src="https://github.com/user-attachments/assets/b22dca02-5f00-469f-b5fc-4be10a8fcb07" />

**Figure 32** — Exécution du script : le secret `making owasp great again` est affiché en clair.

### Validation dans l'application

<img width="735" height="801" alt="Screenshot 2026-05-05 144746" src="https://github.com/user-attachments/assets/af027c54-3a52-4ebd-ba84-a28cd5cd4185" />

**Figure 33** — Saisie du secret dans l'interface. La modal `"Success: This is the correct secret."` confirme la résolution du challenge.

---

## 6. Discussion technique

### Rôle de l'interface JNI (`check.check_code()`)

Cette méthode native sert de pont entre la couche Java (UI) et la librairie C/C++. Elle transmet la saisie utilisateur à `FUN_001012c0` via le mécanisme **JNI (Java Native Interface)**, ce qui empêche d'inspecter la logique de comparaison depuis le bytecode Dalvik.

### Techniques d'obfuscation dans `FUN_001012c0`

| Technique | Description |
|-----------|-------------|
| **LCG** | Génère des valeurs pseudo-aléatoires pour fragmenter le stockage du secret |
| **Control Flow Flattening** | Aplatit le flux d'exécution pour masquer la structure logique |
| **Allocations dynamiques** | Le buffer secret est construit à la volée avec `malloc`, jamais stocké statiquement |

### Natif vs Java : comparaison de la résistance au reverse engineering

| Aspect | Java/Smali | Natif C/C++ (ARM64) |
|--------|-----------|----------------------|
| Décompilation | Quasi-lisible avec JADX | Assembleur difficile à lire |
| Noms de variables | Préservés | Perdus à la compilation |
| Flux de contrôle | Structuré | Peut être aplati/obfusqué |
| Anti-debug | Limité | Accès direct à `/proc`, `ptrace` |

---

## 7. Recommandations défensives

**Ne jamais stocker de secrets en dur dans le code source.** La clé XOR exposée en clair dans le bytecode Java constitue une fuite critique évitable.

**Valider côté serveur, pas côté client.** Toute vérification effectuée sur l'appareil peut être contournée. Un appel HTTPS vers un backend distant est la seule approche robuste.

**Utiliser le Hardware Keystore Android.** Le TEE (Trusted Execution Environment) permet de stocker des secrets dans une enclave matérielle inaccessible même avec les droits root.

**Appliquer une obfuscation industrielle.** Des solutions comme **OLLVM** avec virtualisation de code rendent le reverse engineering exponentiellement plus coûteux.

**Combiner plusieurs techniques anti-tampering.** La vérification CRC-32 de `verifyLibs()` va dans le bon sens, mais des vérifications croisées et redondantes sont nécessaires pour une protection robuste.

---

## 8. Références

- [OWASP Mobile Security Testing Guide (MSTG)](https://owasp.org/www-project-mobile-security-testing-guide/)
- [OWASP UnCrackable Apps](https://github.com/OWASP/owasp-mastg/tree/master/Crackmes)
- [Apktool Documentation](https://apktool.org/)
- [JADX — Dex to Java Decompiler](https://github.com/skylot/jadx)
- [Frida Dynamic Instrumentation](https://frida.re/)
- [Ghidra — NSA Reverse Engineering Framework](https://ghidra-sre.org/)
- [Android JNI Tips](https://developer.android.com/training/articles/perf-jni)

---

*Writeup rédigé dans un cadre académique — Sécurité Mobile et Reverse Engineering Android.*  
*Auteur : Wassim Gharbaoui*
