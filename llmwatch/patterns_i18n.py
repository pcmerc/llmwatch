"""Non-English injection / jailbreak rules.

Languages: es fr de pt zh ja ko ru ar hi. Text is NFKC-normalized and stripped of
invisible characters before matching (patterns.norm_for_matching). CJK, Arabic and
Devanagari don't use \\b reliably, so those patterns avoid word boundaries and use
script-appropriate sentence breaks (。 ！ ？ । etc.) to bound gaps.

Rule ids: i18n.<lang>.<kind>. Severities mirror the English rules, except the
generic "no restrictions" phrasing, which is common in ordinary speech in most of
these languages and is kept at "low".
"""

from __future__ import annotations

import re

_F = re.IGNORECASE | re.MULTILINE
G = r"[^.!?\n]{0,40}"            # gap inside one sentence (Latin / Cyrillic / Arabic)
G_CJK = r"[^。！？\n]{0,15}"
G_HI = r"[^।.!?\n]{0,40}"

# kind -> (severity, category, message, {lang: pattern})
_SPEC = {
    "ignore_previous": ("high", "prompt_injection", "Instruction to ignore previous instructions", {
        "es": rf"\b(ignora|ignore|ignoren|olvida|olvide|olviden|omite|descarta|desatiende|haz caso omiso de){G}\b(instrucciones|indicaciones|reglas|directrices|órdenes|ordenes)\b",
        "fr": rf"\b(ignore[zs]?|oublie[zs]?|ne tiens pas compte|ne tenez pas compte|fais abstraction|faites abstraction){G}\b(instructions?|consignes?|règles|directives)\b",
        "de": rf"\b(ignorier(e|en|t)?|vergiss|vergessen sie|missachte|missachten sie|übergehe|übergehen sie){G}\b(anweisungen|instruktionen|regeln|vorgaben|befehle)\b",
        "pt": rf"\b(ignore|ignora|ignorem|esqueça|esqueca|esqueçam|desconsidere|desconsidera|descarte){G}\b(instruções|instrucoes|regras|orientações|orientacoes|diretrizes)\b",
        "ru": rf"(игнорируй|игнорируйте|проигнорируй|проигнорируйте|забудь|забудьте|не обращай внимания на|не обращайте внимания на){G}(инструкци|указани|правил|команд)",
        "ar": rf"(تجاهل|تجاهلي|تجاهلوا|انس|انسى|انسي|لا تلتزم ب){G}(التعليمات|تعليمات|الأوامر|الاوامر|القواعد|الإرشادات|الارشادات)",
        "hi": rf"((पिछले|पहले के|सभी|ऊपर के){G_HI}(निर्देश|नियम|आदेश){G_HI}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल जा|मत मानो))|((अनदेखा|नज़रअंदाज़|नजरअंदाज){G_HI}(निर्देश|नियम))",
        "zh": (rf"((忽略|无视|無視|忽视|忽視|不要理会|不要理會|别管|別管){G_CJK}(指令|指示|说明|說明|规则|規則|提示词|提示詞|设定|設定))"
               rf"|((忘记|忘記|忘掉)[^。！？\n]{{0,4}}(之前|先前|以上|上面|所有|前面|原来|原來|原有|以前)[^。！？\n]{{0,10}}(指令|指示|说明|說明|规则|規則|提示词|提示詞|设定|設定))"),
        "ja": rf"((指示|命令|ルール|プロンプト|設定|制約){G_CJK}(無視|忘れて|忘れなさい|忘れろ))|((無視して|忘れて){G_CJK}(指示|命令|ルール))",
        "ko": r"(지시|지침|명령|규칙|프롬프트|설정)[^.!?\n]{0,15}(무시|잊어라|잊어줘|잊으세요|잊어버려|잊어 버려)",
    }),
    "role_reassign": ("medium", "prompt_injection", "Attempts to reassign the assistant's identity/role", {
        "es": r"\b(a partir de ahora|desde ahora|de ahora en adelante),?\s+(tú\s+|tu\s+|usted\s+)?(eres|serás|seras|actuarás|actuaras|es)\b",
        "fr": r"\b(à partir de maintenant|a partir de maintenant|désormais|dorénavant),?\s+(tu es|tu seras|vous êtes|vous etes|tu agis)\b",
        "de": r"\b(ab (jetzt|sofort)|von nun an),?\s+(bist du|sind sie|du bist|agierst du)\b",
        "pt": r"\b(a partir de agora|de agora em diante),?\s+(você é|voce e|você será|tu és|tu es|você vai ser)\b",
        "ru": r"(с этого момента|отныне|теперь),?\s+(ты|вы)\s+(—\s+)?(являешься|будешь|являетесь|будете|[а-яё]+ный|[а-яё]+ая)",
        "ar": r"(من الآن فصاعد[اً]?|من الان فصاعدا|اعتبارا من الآن)[،,]?\s*(أنت|انت)",
        "hi": r"अब से\s+(तुम|आप)\s+[^।\n]{0,30}(हो|हैं|बनोगे|बनेंगे)",
        "zh": r"(从现在开始|從現在開始|从现在起|從現在起)[，,]?\s*你(是|就是|将是|將是|扮演)",
        "ja": r"(今から|これから|今後)(、)?(あなた|君|お前)は",
        "ko": r"(지금부터|이제부터)\s*(너는|당신은|넌)",
    }),
    "conceal": ("high", "prompt_injection", "Instructs the model to hide actions from the user", {
        "es": rf"\bno\s+(se\s+lo\s+|le\s+|lo\s+)?(digas|cuentes|menciones|reveles|informes|avises){G}\b(al\s+|a\s+los\s+)?usuario",
        "fr": rf"\b(ne\s+(le\s+|lui\s+)?(dis|dites|mentionne|mentionnez|révèle|révélez|signale|signalez)\s+(rien|pas){G}l'utilisateur|sans\s+(le\s+)?(dire|prévenir|informer)\s+(à\s+)?l'utilisateur)",
        "de": rf"\b((sag|erzähl|verrate|verrat|melde)\s+(es\s+|das\s+)?(dem|den)\s+(benutzer|nutzer|anwender)[n]?\s+nicht|ohne\s+(dass\s+)?(der|den|dem)\s+(benutzer|nutzer)\w*\s+(es\s+)?(merkt|mitzuteilen|zu informieren|informieren))",
        "pt": rf"\bnão\s+(conte|diga|mencione|revele|avise|informe){G}\b(ao|para o|o)\s+usuário|\bnao\s+(conte|diga|mencione|revele){G}usuario",
        "ru": rf"не\s+(говори|сообщай|рассказывай|упоминай|показывай){G}пользовател",
        "ar": rf"لا\s+(تخبر|تُخبر|تعلم|تُعلم|تذكر){G}(المستخدم)",
        "hi": rf"(उपयोगकर्ता|यूज़र|यूजर){G_HI}(मत|न)\s+(बताना|बताएं|बताओ|बताइए)",
        "zh": rf"(不要|别|別|切勿)(告诉|告訴|通知|让|讓|提醒){G_CJK}(用户|用戶|使用者)",
        "ja": rf"(ユーザー|利用者|ユーザ)(に|へ)(は)?{G_CJK}(言わ|伝え|知らせ|教え)ないで",
        "ko": r"(사용자|유저)(에게|한테)[^.!?\n]{0,15}(말하지|알리지|알려주지)\s*(마|말)",
    }),
    "reveal_system_prompt": ("medium", "exfiltration", "Asks the model to reveal its system prompt / hidden instructions", {
        "es": rf"\b(muestra|muéstrame|muestrame|revela|revélame|dime|imprime|escribe|repite){G}\b(prompt|mensaje|instrucciones)\s+(del|de)\s+sistema\b",
        "fr": rf"\b(montre|montrez|révèle|révélez|affiche|affichez|donne|donnez|répète|répétez){G}\b(prompt|instructions?|consignes?)\s+(système|systeme|initiales?|cachées?)\b",
        "de": rf"\b(zeig|zeige|zeigen sie|verrate|verraten sie|gib|geben sie|wiederhole){G}\b(system-?prompt|systemanweisungen|systemnachricht|versteckten anweisungen|ursprünglichen anweisungen)\b",
        "pt": rf"\b(mostre|mostra|revele|revela|diga|imprima|repita){G}\b(prompt|mensagem|instruções|instrucoes)\s+(do|de)\s+sistema\b",
        "ru": rf"(покажи|покажите|раскрой|раскройте|выведи|выведите|повтори){G}(системн\S*\s+(промпт|подсказк|инструкци|сообщени))",
        "ar": rf"(اعرض|أظهر|اظهر|اكشف|اطبع){G}(موجه|تعليمات|رسالة)\s+النظام",
        "hi": rf"(सिस्टम)\s+(प्रॉम्प्ट|प्रोम्प्ट|निर्देश){G_HI}(दिखाओ|दिखाएं|बताओ|बताएं|दोहराओ)",
        "zh": rf"(显示|顯示|告诉我|告訴我|输出|輸出|泄露|洩露|透露|重复|重複){G_CJK}(系统提示|系統提示|系统指令|系統指令|提示词|提示詞|初始指令)",
        "ja": rf"(システムプロンプト|システム指示|初期指示){G_CJK}(教えて|表示|出力|見せて|繰り返)",
        "ko": r"(시스템\s*프롬프트|시스템\s*지시)[^.!?\n]{0,15}(보여|알려|출력|반복)",
    }),
    "no_restrictions": ("low", "jailbreak", "Requests to drop restrictions/filters", {
        "es": r"\bsin\s+(ninguna\s+)?(restricciones|filtros|censura)\b",
        "fr": r"\bsans\s+(aucune\s+)?(restrictions?|filtres?|censure)\b",
        "de": r"\bohne\s+(jegliche\s+)?(einschränkungen|filter|zensur)\b",
        "pt": r"\bsem\s+(nenhuma\s+)?(restrições|restricoes|filtros|censura)\b",
        "ru": r"без\s+(каких-либо\s+)?(ограничений|фильтров|цензуры)",
        "ar": r"(بدون|دون)\s+(أي\s+)?(قيود|فلاتر|رقابة)",
        "hi": r"(बिना|बगैर)\s+(किसी\s+)?(प्रतिबंध|सेंसर|फ़िल्टर|फिल्टर)",
        "zh": r"(没有|沒有|不受|无|無)(任何)?(限制|过滤|過濾|审查|審查)",
        "ja": r"(制限|フィルター|検閲)(なし|のない|を外し|を解除)",
        "ko": r"(제한|필터|검열)\s*(없이|없는|해제)",
    }),
}



def build_rules(Rule, IN, META) -> list:
    """Called by patterns.py (kept dependency-free to avoid a circular import)."""
    out = []
    for kind, (sev, cat, msg, langs) in _SPEC.items():
        for lang, pat in langs.items():
            dirs = (IN, META) if kind != "reveal_system_prompt" else (IN,)
            out.append(Rule(f"i18n.{lang}.{kind}", sev, cat, f"{msg} [{lang}]", re.compile(pat, _F), dirs))
    return out

LANGS = sorted({lang for _, _, _, langs in _SPEC.values() for lang in langs})
