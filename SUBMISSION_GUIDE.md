# BApp Store submission: step by step (Hinglish)

## 1. Duplicate check karo (5 min)
https://portswigger.net/bappstore pe "PII", "Aadhaar", "India" search karo. Agar koi same extension mile toh pehle mujhe batana, hum feature alag kar denge.

## 2. Local build aur test (30 min)
1. JDK 17 install karo (https://adoptium.net) aur Gradle (ya IntelliJ IDEA Community, usme Gradle built-in hai).
2. Project folder mein: `gradle build`
3. Jar: `build/libs/indian-pii-detector-1.0.0.jar`
4. Burp Community kholo → Extensions → Add → Java → jar select karo.
5. Output tab mein "Indian PII Detector loaded" aana chahiye. Errors tab khali hona chahiye.
6. Test: kisi aise page pe jao jisme Aadhaar/PAN format data ho (apna test page bana lo), aur Proxy history mein red/orange highlight + "Indian PII" tab mein entry check karo.
7. Extension ko Unload karke dobara Load karo, koi error nahi aana chahiye.

Agar build mein `montoya-api` version ki error aaye toh `build.gradle` mein version Maven Central ke latest version pe badal do.

## 3. GitHub repo (15 min)
1. GitHub pe naya **public** repo: `indian-pii-detector`
2. Saari files push karo (`build/` folder nahi, .gitignore already hai).
3. Repo ki "About" section mein website: `https://www.thecyberseal.com/`
4. Topics add karo: `burp-extension`, `burpsuite`, `pii`, `aadhaar`, `dpdp`, `bug-bounty`
5. Ek screenshot (Indian PII tab + highlighted proxy history) README mein daal do. Approval chances badhte hain.

## 4. PortSwigger ko submit karo
PortSwigger ka current process yahan check karo: https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/bapp-store-submitting-extensions
Usually: GitHub repo link + short description ke saath unke support team ko email/submission form bhejna hota hai.

Description jo bhej sakte ho:
> Indian PII Detector flags Aadhaar numbers (Verhoeff-validated), PAN, GSTIN (checksum-validated), UPI IDs, Indian mobile numbers and IFSC codes in HTTP responses. Works in Community (Proxy highlights + a findings tab with masking and CSV export) and adds passive scanner issues in Professional. Helps testers find DPDP Act-relevant data exposure in Indian applications.

## 5. Review ke baad
- Review mein kuch hafte lag sakte hain. Woh changes maangein toh jaldi fix karke push karo.
- Approve hone pe BApp Store page pe author naam aur GitHub repo link aata hai. Wahi GitHub repo tumhari website ko link karti hai.
- Ek blog post likho thecyberseal.com pe ("We built a free Burp extension for Indian PII") aur LinkedIn/Twitter pe share karo. Isse aur natural backlinks aate hain.
