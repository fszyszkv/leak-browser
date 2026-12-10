# 🕵️ Leak-Browser

**Wersja:** 2.4  
**Autor:** fszyszkv  
**Język:** Python 100%  

Zaawansowane narzędzie CLI do przeszukiwania wycieków danych (online i offline) oraz dehaszowania haseł. Leak-Browser łączy w sobie wiele źródeł i metod, oferując przejrzyste raporty w formatach TXT, HTML i JSON.

---

## ✨ Funkcje

- 🔍 **Tryby online**:
  - `email` – sprawdzanie konkretnego adresu e-mail (LeakDB + XposedOrNot).
  - `email-domains` – sprawdzanie całej domeny e-mail (LeakDB).
  - `domain` – sprawdzanie domeny strony internetowej (`leaker` + LeakDB).
- 📥 **Tryby offline (`dumps`)**:
  - `-p` (parser) – własny, zaawansowany parser lokalnych plików z dumpami (`.txt`, `.gz`).
  - `-bc` (Breach Compilation) – błyskawiczne przeszukiwanie folderów BC przy użyciu `h8mail` (z fallbackiem na Windows).
- 🔓 **Dehaszowanie**:
  - Obsługa algorytmów: MD5, SHA1, SHA256, SHA512, NTLM.
  - Wsparcie dla lokalnych list słów (`--wordlist`) oraz API Weakpass.
  - Inteligentne dehaszowanie zahaszowanych loginów (e-maili), aby umożliwić ich znalezienie podczas wyszukiwania substringowego.
- 📊 **Raportowanie**:
  - Automatyczne generowanie czytelnych raportów w formatach `.txt`, `.html` oraz surowych danych `.json` w katalogu `output/`.

---

## 🚀 Nowości w wersji 2.4

- `-d` – wyszukiwanie po **substringie** (nie tylko dokładny sufiks domeny).
- `-dh` – automatyczne dehaszowanie zahaszowanych loginów (e-maili), aby `-d` mógł je skutecznie znaleźć.
- `--max-dehash-logins` – możliwość ustawienia limitu dehaszowania zahaszowanych loginów (ochrona przed długim czasem przetwarzania).
- Pełna obsługa kombinacji flag: `-p` / `-bc` + `-e` / `-d` + `-dh`.

---

## 📋 Wymagania

- Python 3.8 lub nowszy
- Zależności Pythona (zdefiniowane w `requirements.txt`)
- **Opcjonalne narzędzia zewnętrzne**:
  - [`h8mail`](https://github.com/khast3x/h8mail) – wymagany do trybu `-bc` (Breach Compilation).
  - [`leaker`](https://github.com/hect0r7/leaker) – wymagany do zaawansowanego wyszukiwania domen online.

---

## ⚙️ Instalacja

1. Sklonuj repozytorium:
   ```bash
   git clone https://github.com/fszyszkv/leak-browser.git
   cd leak-browser