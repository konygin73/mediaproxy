
//плохое выравнивание пакетов: ffmpeg -re -i bunny.mp4 -c:v libx264 -an -preset ultrafast -tune zerolatency -profile:v baseline -bf 0 -g 30 -f rtsp -rtsp_transport udp rtsp://127.0.0.1:8554/live
//ffmpeg -re -i bunny.mp4 -c:v libx264 -an -f rtsp -rtsp_transport udp rtsp://127.0.0.1:8554/live
//vlc rtsp://192.168.1.220:9554/live //vlc -vvv rtsp://192.168.1.220:9554/live
//ffplay rtsp://192.168.1.220:9554/live

//ffmpeg -re -i bunny.mp4 -c:v libx264 -an -flags +global_header -f rtp rtp://127.0.0.1:9554 -sdp_file stream.sdp
//vlc udp://@127.0.0.1:9554

#include <iostream>
#include <vector>
#include <string>
#include <thread>
#include <mutex>
#include <map>
#include <array>
#include <regex>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <chrono>
#include <sstream>
#include <atomic>
#include <random>

const uint32_t MAX_RTP_SIZE = 2048;
uint32_t SOURCE_PORT = 8554;
uint32_t VIEWER_PORT = 9554;
uint32_t BIND_UDP_PORT = 5000;
const uint32_t FPS = 3000;

std::string read_full_body(int fd, const std::string& headers, const std::string& current_body) {
    std::smatch m;
    if (std::regex_search(headers, m, std::regex("Content-Length:\\s*(\\d+)"))) {
        size_t total_expected = std::stoul(m.str(1));
        std::string full_body = current_body;

        while (full_body.size() < total_expected) {
            char buf[1024];
            ssize_t n = recv(fd, buf, std::min(sizeof(buf), total_expected - full_body.size()), 0);
            if (n <= 0) break;
            full_body.append(buf, n);
        }
        return full_body;
    }
    return current_body;
}

std::vector<char> base64_decode(const std::string& in) {
    std::vector<char> out;
    std::vector<int> T(256, -1);
    for (int i = 0; i < 64; i++) T["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[i]] = i;
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (T[c] == -1) break;
        val = (val << 6) + T[c];
        valb += 6;
        if (valb >= 0) { out.push_back(char((val >> valb) & 0xFF)); valb -= 8; }
    }
    return out;
}

struct RtpPacket {
    std::array<char, MAX_RTP_SIZE> data;
    size_t len;
};

class GopCache {
private:
    std::map<int, RtpPacket> m_metadata;//SPS (7), PPS (8), STAP-A (24)

    std::vector<RtpPacket> m_staging_iframe;//Накапливаемый "черновик" I-кадра
    std::chrono::steady_clock::time_point m_staging_start_time;//Время начала захвата

    std::vector<RtpPacket> m_stable_iframe;//Готовый к отправке I-кадр
    std::chrono::steady_clock::time_point m_stable_start_time;//Время для готового кадра

    bool m_capturing = false;//начался перехват I кадра
    uint32_t m_last_ts = 0;//хранит Timestamp последнего кадра
    uint32_t m_ssrc = 123;//номер источника
    std::mutex m_mtx;

public:
    uint32_t get_ssrc() const { return m_ssrc; }

    void process(const char *buf, size_t len) {
        if (len < 13) return;

        int cc = buf[0] & 0x0F;
        int payload_offset = 12 + (cc * 4);
        if (len <= payload_offset) return;

        uint32_t packet_ts;
        memcpy(&packet_ts, buf + 4, 4);
        packet_ts = ntohl(packet_ts);

        unsigned char fu_indicator = (unsigned char)buf[payload_offset];
        int raw_nal_type = fu_indicator & 0x1F;
        int nal_type = raw_nal_type;

        std::lock_guard<std::mutex> lock(m_mtx);

        if (raw_nal_type == 28) {
            if (len <= payload_offset + 1) return;
            unsigned char fu_header = (unsigned char)buf[payload_offset + 1];
            nal_type = fu_header & 0x1F;//Вот здесь лежит 5 (IDR), 1 (P) и т.д.
        }

        // 2. Метаданные (SPS/PPS/STAP-A) - всегда отдельно
        if (nal_type == 7 || nal_type == 8 || nal_type == 24) {
            RtpPacket& p = m_metadata[nal_type];
            memcpy(p.data.data(), buf, len);
            p.len = len;
        }

        // 3. ПРОВЕРКА НАЧАЛА (IDR / I-Frame)
        bool is_start = false;
        if (nal_type == 5) {
            is_start = true;
        } else if (nal_type == 28) {
            unsigned char fu_header = (unsigned char)buf[payload_offset + 1];
            if ((fu_header & 0x1F) == 5 && (fu_header & 0x80)) {
                is_start = true;
            }
        }

        if (is_start) {
            if (packet_ts != m_last_ts) {
                m_staging_iframe.clear();
                m_staging_start_time = std::chrono::steady_clock::now();
                m_capturing = true;
                m_last_ts = packet_ts;
                std::cout << "--- New I-Frame Start ---" << std::endl;
            }
        }

        if (m_capturing && packet_ts == m_last_ts) {
            RtpPacket p;
            memcpy(p.data.data(), buf, len);
            p.len = len;

            {
                uint16_t current_original_seq;
                memcpy(&current_original_seq, p.data.data() + 2, 2);
                current_original_seq = ntohs(current_original_seq);

                uint32_t current_original_ts;
                memcpy(&current_original_ts, p.data.data() + 4, 4);
                current_original_ts = ntohl(current_original_ts);

                //std::cout << "[GOP] append I seq: " << current_original_seq
                //          << " ts: " << current_original_ts << std::endl;
            }

            m_staging_iframe.push_back(p);
        }

        bool marker = (buf[1] & 0x80) != 0;
        if (marker && m_capturing) {
            m_stable_iframe = m_staging_iframe;
            m_stable_start_time = m_staging_start_time;
            m_capturing = false;

            uint32_t current_original_ts;
            memcpy(&current_original_ts, m_stable_iframe[0].data.data() + 4, 4);
            current_original_ts = ntohl(current_original_ts);

            uint32_t final_ts = htonl(current_original_ts);
            for(auto &[type, p] : m_metadata) {//всем метадата записываем тот же seq и timestamp что и у I кадра
                memcpy(p.data.data() + 4, &final_ts, 4);
            }
            //std::cout << "[GOP FIXED] Packets: " << m_stable_iframe.size() << std::endl;
        }
    }

    void inject_raw_nal(int type, const std::vector<char>& nal) {
        std::lock_guard<std::mutex> lock(m_mtx);
        RtpPacket p;
        memset(p.data.data(), 0, 12);
        p.data[0] = (char)0x80;//RTP Version 2
        p.data[1] = (char)96;//Payload Type (H264)
        p.data[1] &= ~0x80;//сброс Marker - последний пакет
        memcpy(p.data.data() + 12, nal.data(), nal.size());
        uint32_t n_ssrc = htonl(m_ssrc);
        memcpy(p.data.data() + 8, &n_ssrc, 4);
        p.len = 12 + nal.size();

        {
            uint16_t current_original_seq;
            memcpy(&current_original_seq, p.data.data() + 2, 2);
            current_original_seq = ntohs(current_original_seq);

            uint32_t current_original_ts;
            memcpy(&current_original_ts, p.data.data() + 4, 4);
            current_original_ts = ntohl(current_original_ts);

            std::cout << "[GOP] append nal seq: " << current_original_seq
                      << " ts: " << current_original_ts << std::endl;
        }

        m_metadata[type] = p;
    }

    std::vector<RtpPacket> get_metadata_only() {
        std::lock_guard<std::mutex> lock(m_mtx);
        std::vector<RtpPacket> res;
        // Вариант А: Камера шлет SPS и PPS раздельно
        if (m_metadata.count(7)) res.push_back(m_metadata[7]);
        if (m_metadata.count(8)) res.push_back(m_metadata[8]);
        // Вариант Б: Камера шлет агрегированный пакет (STAP-A)
        // Если 7 и 8 нет, но есть 24 — отдаем его
        if (res.empty() && m_metadata.count(24)) {
            res.push_back(m_metadata[24]);
        }
        if (res.empty()) {
            std::cout << "metadata empty" << std::endl;
        }
        return res;
    }

    // Полный набор для быстрого старта нового клиента
    std::vector<RtpPacket> get_full_gop() {
        std::lock_guard<std::mutex> lock(m_mtx);
        std::vector<RtpPacket> res;
        // Вариант А: Камера шлет SPS и PPS раздельно
        if (m_metadata.count(7)) res.push_back(m_metadata[7]);
        if (m_metadata.count(8)) res.push_back(m_metadata[8]);
        // Вариант Б: Камера шлет агрегированный пакет (STAP-A)
        // Если 7 и 8 нет, но есть 24 — отдаем его
        if (res.empty() && m_metadata.count(24)) {
            res.push_back(m_metadata[24]);
        }
        if (res.empty()) {
            std::cout << "metadata empty" << std::endl;
            return res;
        }
        if(m_stable_iframe.empty())
        {
            return std::vector<RtpPacket>();
        }
        res.insert(res.end(), m_stable_iframe.begin(), m_stable_iframe.end());
        if (res.empty()) {
            std::cout << "[ERR] Кэш абсолютно пуст!" << std::endl;
        }
        else {
            bool has_meta = false;
            bool has_video = false;
            for (const auto& p : res) {
                int nal = (unsigned char)p.data[12] & 0x1F;
                if (nal == 7 || nal == 8 || nal == 24) has_meta = true;
                if (nal == 5 || nal == 28) has_video = true;
            }
            if (!has_meta) std::cout << "[WARN] В кэше отсутствуют метаданные (SPS/PPS/STAP-A)!" << std::endl;
            if (!has_video) std::cout << "[WARN] В кэше отсутствует тело кадра (IDR)!" << std::endl;
        }
        std::cout << "[INFO] full_gop содержит пакетов: " << res.size() << std::endl;
        return res;
    }
};

std::atomic<std::chrono::steady_clock::time_point> g_last_source_time{std::chrono::steady_clock::now()};
GopCache g_cache;

struct Client {
    sockaddr_in m_addr;
    uint16_t m_seq = 1;//записан номер для передачи
    //uint16_t m_last_origin_seq = 0;
    uint32_t m_last_sent_ts = 0;//ts - последний отправленный
    uint32_t m_last_original_ts = 0;//ts из пакетов - для расчета текущего
    bool m_first_packet = true;//первый пакет - работает один раз - начальная инициализация seq и ts
    bool m_needs_realign = true;//надо переключиться на реальное видео - пересчитать смещение и послать мемо + I кадр
    std::mutex m_mtx;

    //uint16_t m_log_last_seq = 0;
    uint32_t m_log_last_ts = 0;
    std::chrono::steady_clock::time_point m_send_time;

    void send_rtp(int fd, char* buf, size_t len, bool is_stub, bool newFrame) {

        //::sendto(fd, buf, len, 0, (struct sockaddr*)&m_addr, sizeof(m_addr)); return;//test

        std::lock_guard<std::mutex> lock(m_mtx);

        uint16_t current_original_seq;
        memcpy(&current_original_seq, buf + 2, 2);
        current_original_seq = ntohs(current_original_seq);

        uint32_t current_original_ts;
        memcpy(&current_original_ts, buf + 4, 4);
        current_original_ts = ntohl(current_original_ts);

        if (m_first_packet) {//инициализация
            //m_last_origin_seq = current_original_seq;
            m_last_sent_ts = current_original_ts;
            m_last_original_ts = current_original_ts;
            m_first_packet = false;
            return;
        }
        if (is_stub) {//заглушка
            if (newFrame) {
                m_last_sent_ts += FPS;
            }
            if(!m_needs_realign) {//требует восстановления
                m_needs_realign = true;
                std::cout << "[Z]";
            }
        } else {//живые данные
            if (m_needs_realign) {//требуется восстановление из кэша после заглушки
                if(!newFrame) {//только с начала кадра
                    return;
                }
                // Плавная стыковка при возврате живого видео
                m_last_sent_ts += FPS;//для I кадра
                m_last_original_ts = current_original_ts;
                m_needs_realign = false;

                // 1. Анализируем NAL тип (начинается с 13-го байта в RTP)
                int rtp_header_size = 12;
                int nal_type = (unsigned char)buf[rtp_header_size] & 0x1F;
                bool is_I_key = (nal_type == 5 || (nal_type == 28 && ((unsigned char)buf[rtp_header_size + 1] & 0x1F) == 5));

                if (is_I_key) {
                    auto meta = g_cache.get_metadata_only();
                    for (auto& p : meta) {
                        std::cout << "[M]";
                        send_packet(fd, p.data.data(), p.len);
                    }
                    std::cout << "[INFO] send metadata_only" << std::endl;
                } else {
                    auto gop = g_cache.get_full_gop();
                    for (size_t i = 0; i < gop.size(); ++i) {
                        std::cout << "[I]";
                        send_packet(fd, gop[i].data.data(), gop[i].len);
                    }
                    std::cout << "[INFO] send full_gop" << std::endl;
                    m_last_sent_ts += FPS;//для передачи полученного следующего кадра
                }
                std::cout << "[SSSSS]";
            } else if (current_original_ts != m_last_original_ts) {
                uint32_t diff = current_original_ts - m_last_original_ts;
                if (diff > 90000 && current_original_ts > m_last_original_ts) {
                    std::cout << "[E] diff is: " << diff << std::endl;
                    diff = FPS;
                }
                m_last_sent_ts += diff;
                m_last_original_ts = current_original_ts;
                //std::cout << "[L]";
            }
            //else {
            //    std::cout << "[+]";
            //}
        }
        send_packet(fd, buf, len);
    }

    void send_packet(int fd, char* buf, size_t len) {

        if (len > 1500) {
            std::cout << "####################Long packet: " << len << std::endl;
        }

        char out_buf[MAX_RTP_SIZE];
        memcpy(out_buf, buf, len);

        uint16_t n_seq = htons(m_seq++);
        memcpy(out_buf + 2, &n_seq, 2);

        uint32_t final_ts = htonl(m_last_sent_ts);
        memcpy(out_buf + 4, &final_ts, 4);

        uint32_t final_ssrc = g_cache.get_ssrc();
        final_ssrc = htonl(final_ssrc);
        memcpy(out_buf + 8, &final_ssrc, 4);

        {
            //uint16_t current_original_seq;
            //memcpy(&current_original_seq, out_buf + 2, 2);
            //current_original_seq = ntohs(current_original_seq);

            uint32_t current_original_ts;
            memcpy(&current_original_ts, out_buf + 4, 4);
            current_original_ts = ntohl(current_original_ts);

            auto now = std::chrono::steady_clock::now();
            if (m_send_time.time_since_epoch().count() == 0) {
                m_send_time = now;
            }
            long diff = std::chrono::duration_cast<std::chrono::microseconds>(now - m_send_time).count();
            m_send_time = now;

            uint32_t current_original_ssrc;
            memcpy(&current_original_ssrc, out_buf + 8, 4);
            current_original_ssrc = ntohl(current_original_ssrc);

            //std::cout << " seq=" << current_original_seq << " ts=" << current_original_ts << " mks:" << diff;

            //if (current_original_seq != m_log_last_seq + 1) {
            //    std::cout << "#######";
            //}
            //m_log_last_seq = current_original_seq;

            if (current_original_ts != m_log_last_ts) {
                //if (current_original_ts > m_log_last_ts) {
                //    std::cout << "++";
                //}
                if (current_original_ts < m_log_last_ts) {
                    std::cout << "X";
                }
                m_log_last_ts = current_original_ts;
            }
            //std::cout << std::endl;
        }

        ::sendto(fd, out_buf, len, 0, (struct sockaddr*)&m_addr, sizeof(m_addr));
    }
};

std::map<std::string, Client> g_clients;
std::mutex g_clients_mtx;
std::string g_sdp = "";
int g_udp_fd;

void udp_worker() {
    g_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if(g_udp_fd < 0) {
        std::cout << "[ERROR] create socket" << std::endl;
        return;
    }

    int rcvbuf = 2 * 1024 * 1024;//2 МБ
    if(setsockopt(g_udp_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
        std::cout << "[ERROR] set socket SO_RCVBUF" << std::endl;
        return;
    }

    sockaddr_in a{AF_INET, htons(BIND_UDP_PORT), INADDR_ANY};
    if(bind(g_udp_fd, (struct sockaddr*)&a, sizeof(a)) < 0) {
        std::cout << "[ERROR] binding socket" << std::endl;
        return;
    }
    std::cout << "[INFO] binding socket port: " << BIND_UDP_PORT << std::endl;

    uint32_t last_original_ts = 0xFFFFFFFF;
    uint16_t last_original_seq = 0;
    char buf[MAX_RTP_SIZE];
    while (true) {
        ssize_t n = recv(g_udp_fd, buf, MAX_RTP_SIZE, 0);
        if (n <= 0) {
            std::cout << "[W] continue" << std::endl;
            continue;
        }

        g_last_source_time.store(std::chrono::steady_clock::now());

        g_cache.process(buf, n);

        bool is_start_frame = false;

        uint16_t current_original_seq;
        memcpy(&current_original_seq, buf + 2, 2);
        current_original_seq = ntohs(current_original_seq);
        if (current_original_seq != last_original_seq + 1) {
            std::cout << "[INFO] lost packet:" << last_original_seq + 1 << std::endl;
        }
        last_original_seq = current_original_seq;

        uint32_t current_original_ts;
        memcpy(&current_original_ts, buf + 4, 4);
        if (current_original_ts != last_original_ts) {
            last_original_ts = current_original_ts;
            is_start_frame = true;
        }

        std::lock_guard<std::mutex> lock(g_clients_mtx);
        for (auto& [id, c] : g_clients) {
            c.send_rtp(g_udp_fd, buf, n, false, is_start_frame);
        }
    }
}

void global_stub_worker() {
    while (true) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));

        {
            std::lock_guard<std::mutex> lock(g_clients_mtx);
            if (g_clients.empty()) continue; // Если клиентов нет, спим дальше
        }

        auto now = std::chrono::steady_clock::now();
        auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(now - g_last_source_time.load()).count();

        if (diff > 500) {
            std::cout << "[INFO] Источник потерян." << std::endl;
            std::vector<RtpPacket> stub = g_cache.get_full_gop();
            if (!stub.empty()) {
                std::lock_guard<std::mutex> lock(g_clients_mtx);
                for (auto& [id, c] : g_clients) {
                    if(!c.m_needs_realign) {//нужно будет восстановить живое видео
                        c.m_needs_realign = true;
                    }
                    bool firstFrame = true;
                    for (auto& p : stub) {
                        c.send_rtp(g_udp_fd, p.data.data(), p.len, true, firstFrame);//все входят в один фрейм и имеют одинаковый timestamp
                        firstFrame = false;
                    }
                }
            }
        }
    }
}

void rtsp_session(int fd, sockaddr_in addr, bool is_source) {
    char raw_buf[4096];
    std::string session_id = "ABCDEF123";//std::string session_id = std::to_string(rand() % 1000000);
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr.sin_addr, ip, INET_ADDRSTRLEN);
    std::string cid = ip + std::string(":") + std::to_string(ntohs(addr.sin_port));
    int client_port = 0;
    while (true) {
        memset(raw_buf, 0, sizeof(raw_buf));
        ssize_t n = recv(fd, raw_buf, sizeof(raw_buf) - 1, 0);
        if (n <= 0) break;
        std::string request(raw_buf, n);
        std::smatch m;
        std::string current_cseq = "1";
        if (std::regex_search(request, m, std::regex("CSeq:\\s*(\\d+)"))) {
            current_cseq = m.str(1);
        }
        std::cout << "[LOG] " << ip << (is_source ? " (Src)" : " (Vwr)") << " >> " << request.substr(0, request.find("\r\n")) << std::endl;
        std::stringstream res;
        res << "RTSP/1.0 200 OK\r\nCSeq: " << current_cseq << "\r\n";
        if (is_source && request.find("ANNOUNCE") != std::string::npos) {
            size_t separator = request.find("\r\n\r\n");
            if (separator != std::string::npos) {
                std::string headers = request.substr(0, separator);
                std::string initial_body = request.substr(separator + 4);
                g_sdp = read_full_body(fd, headers, initial_body);

                if (!g_sdp.empty()) {
                    std::cout << "[SDP] Captured: " << g_sdp.size() << " bytes." << std::endl;
                    std::regex sps_pps_regex("sprop-parameter-sets=([A-Za-z0-9+/=]+),([A-Za-z0-9+/=]+)");
                    if (std::regex_search(g_sdp, m, sps_pps_regex)) {
                        for (size_t i = 1; i <= 2; ++i) {
                            std::string st = m.str(i);
                            std::vector<char> nal = base64_decode(st);
                            if (!nal.empty()) {
                                int type = nal[0] & 0x1F;
                                g_cache.inject_raw_nal(type, nal);
                                std::cout << "[SDP] Injected NAL " << type << " from Base64" << std::endl;
                            }
                        }
                    }
                } else {
                    std::cerr << "[ERR] SDP is empty after reading!" << std::endl;
                }
            }
            res << "\r\n";
        }
        else if (is_source && request.find("SETUP") != std::string::npos) {
            res << "Transport: RTP/AVP/UDP;unicast;server_port=" << BIND_UDP_PORT << "-" << (BIND_UDP_PORT + 1) << "\r\n";//5000-5001\r\n";
            res << "Session: " << session_id << "\r\n\r\n";
        }
        else if (is_source && request.find("RECORD") != std::string::npos) {
            res << "\r\n";
        }
        else if (!is_source && request.find("DESCRIBE") != std::string::npos) {
            if (g_sdp.empty()) {
                res.str(""); // Чистим стрим
                res << "RTSP/1.0 404 Not Found\r\nCSeq: " << current_cseq << "\r\n\r\n";
            } else {
                res << "Content-Base: rtsp://" << ip << ":" << VIEWER_PORT << "/\r\n";
                res << "Content-Type: application/sdp\r\nContent-Length: " << g_sdp.size() << "\r\n\r\n" << g_sdp;
            }
        }
        else if (!is_source && request.find("SETUP") != std::string::npos) {
            if (std::regex_search(request, m, std::regex("client_port=(\\d+)"))) {
                client_port = std::stoi(m.str(1));
            }
            res << "Transport: RTP/AVP;unicast;client_port=" << client_port << "-" << client_port+1 << "\r\n";
            res << "Session: " << session_id << "\r\n\r\n";
        }
        else if (!is_source && request.find("PLAY") != std::string::npos) {
            // (Логика PLAY из предыдущих ответов: Pacing + Synced)
            {
                std::lock_guard<std::mutex> lock(g_clients_mtx);
                Client& c = g_clients[cid];
                c.m_addr = addr; c.m_addr.sin_port = htons(client_port);
                //c.m_seq = rand() % 0xFFFF; c.m_active = true; c.m_synced = false;
            }
            //std::thread(send_pacing_cache, g_udp_fd, cid, g_cache.get_full_gop()).detach();
            std::cout << "[LOG] Play " << ip << std::endl;
            res << "Session: " << session_id << "\r\n\r\n";
        } else {
            res << "\r\n";
        }
        std::string final_res = res.str();
        send(fd, final_res.c_str(), final_res.size(), 0);
    }
    if (!is_source) { std::lock_guard<std::mutex> lock(g_clients_mtx); g_clients.erase(cid); }
    close(fd);
}

void start_server(int port, bool is_source) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if(s < 0) {
        std::cout << "error create socket" << std::endl;
        return;
    }
    int o = 1;
    if(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &o, sizeof(o)) < 0) {
        std::cout << "error setsockopt" << std::endl;
        return;
    }
    sockaddr_in a{AF_INET, htons(port), INADDR_ANY};
    if (bind(s, (struct sockaddr*)&a, sizeof(a)) < 0) {
        std::cout << "error bind" << std::endl;
        return;
    }
    if(listen(s, 10) < 0) {
        std::cout << "error listen" << std::endl;
        return;
    }
    while (true) {
        sockaddr_in ca; socklen_t cl = sizeof(ca);
        int cf = accept(s, (struct sockaddr*)&ca, &cl);
        if (cf >= 0) {
            std::thread(rtsp_session, cf, ca, is_source).detach();
        } else {
            std::cout << "error accept" << std::endl;
        }
    }
}

int get_random_even(int min, int max) {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(min / 2, max / 2);
    return dis(gen) * 2;
}

int main(int argc, char* argv[]) {
    int rnd = get_random_even(0, 500);
    BIND_UDP_PORT += rnd;

    std::vector<std::string> args(argv + 1, argv + argc);
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "-i" && i + 1 < args.size()) {
            int input_port = std::stoi(args[++i]);
            if(input_port < 0 || input_port >= 0xFFFF) {
                std::cout << "[ERROR} RTSP Source port: " << input_port << std::endl;
                return 0;
            }
            SOURCE_PORT = input_port;
        } else if (args[i] == "-o" && i + 1 < args.size()) {
            int output_port = std::stoi(args[++i]);
            if(output_port < 0 || output_port >= 0xFFFF) {
                std::cout << "[ERROR} RTSP Output port: " << output_port << std::endl;
                return 0;
            }
            VIEWER_PORT = output_port;
        }
    }

    if(SOURCE_PORT == VIEWER_PORT) {
        std::cout << "[ERROR} RTSP Source port == Output port" << std::endl;
        return 0;
    }

    std::thread(udp_worker).detach();
    std::thread(global_stub_worker).detach();
    std::thread(start_server, SOURCE_PORT, true).detach();
    std::thread(start_server, VIEWER_PORT, false).detach();

    std::cout << "RTSP HUB STARTED\nSource port: " << SOURCE_PORT << "\nViewer port: " << VIEWER_PORT << std::endl;

    while(true) pause();
    return 0;
}
