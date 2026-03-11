import json
import pandas as pd
import matplotlib.pyplot as plt


LOG_FILE = "suricata_eve_sample.jsonl"


# загрузка логов
def load_logs(filename):

    logs = []

    with open(filename, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            if line != "":
                log = json.loads(line)
                logs.append(log)

    return logs


# анализ логов
def analyze_logs(logs):

    suspicious_ips = {}
    alerts = []

    for log in logs:

        src_ip = log.get("src_ip", "unknown")
        event_type = log.get("event_type", "")

        # считаем сколько раз встречается IP
        if src_ip not in suspicious_ips:
            suspicious_ips[src_ip] = 0

        suspicious_ips[src_ip] += 1

        # если alert событие
        if event_type == "alert":

            signature = log.get("alert", {}).get("signature", "unknown")
            severity = log.get("alert", {}).get("severity", "unknown")

            alerts.append({
                "source": "suricata",
                "src_ip": src_ip,
                "signature": signature,
                "severity": severity
            })

    return suspicious_ips, alerts


# имитация второго источника данных (API)
def check_ip_reputation(ip):

    if ip.startswith("185.") or ip.startswith("45."):

        return {
            "source": "api_imitation",
            "ip": ip,
            "status": "suspicious",
            "detections": 2
        }

    else:

        return {
            "source": "api_imitation",
            "ip": ip,
            "status": "clean",
            "detections": 0
        }


# имитация отправки уведомления
def send_notification(message):

    print("Уведомление отправлено:")
    print(message)


# реагирование на угрозы
def react_to_threats(alerts, api_results):

    print("\n=== Реагирование на угрозы ===\n")

    for alert in alerts:

        print("Найдена угроза:", alert["signature"])
        print("Источник:", alert["src_ip"])
        print()

    for result in api_results:

        if result["status"] == "suspicious":

            print("Имитация блокировки IP:", result["ip"])

            message = "Обнаружен подозрительный IP " + result["ip"]

            send_notification(message)

            print()


# сохранение отчета
def save_report(alerts, api_results):

    report = []

    for a in alerts:
        report.append(a)

    for r in api_results:
        report.append(r)

    df = pd.DataFrame(report)

    df.to_csv("report.csv", index=False, encoding="utf-8-sig")

    with open("report.json", "w", encoding="utf-8") as file:

        json.dump(report, file, ensure_ascii=False, indent=4)


# построение графика
def build_graph(suspicious_ips):

    ips = []
    counts = []

    for ip in suspicious_ips:

        ips.append(ip)
        counts.append(suspicious_ips[ip])

    plt.bar(ips, counts)

    plt.title("Количество событий по IP")
    plt.xlabel("IP")
    plt.ylabel("Количество")

    plt.savefig("graph.png")


def main():

    print("Запуск программы мониторинга угроз")

    logs = load_logs(LOG_FILE)

    suspicious_ips, alerts = analyze_logs(logs)

    api_results = []

    for ip in suspicious_ips:

        result = check_ip_reputation(ip)

        api_results.append(result)

    react_to_threats(alerts, api_results)

    save_report(alerts, api_results)

    build_graph(suspicious_ips)

    print("Работа завершена")
    print("Созданы файлы report.csv report.json graph.png")


if __name__ == "__main__":
    main()