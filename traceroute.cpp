#include "traceroute.h"

// ****************************************************************************
// * Compute the Internet Checksum over an arbitrary buffer.
// * (written with the help of ChatGPT 3.5)
// ****************************************************************************
uint16_t checksum(unsigned short *buffer, int size) {
    unsigned long sum = 0;
    while (size > 1) {
        sum += *buffer++;
        size -= 2;
    }
    if (size == 1) {
        sum += *(unsigned char *) buffer;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (unsigned short) (~sum);
}


int main (int argc, char *argv[]) {
  std::string destIP;

  // ********************************************************************
  // * Process the command line arguments
  // ********************************************************************
  int opt = 0;
  while ((opt = getopt(argc,argv,"t:d:")) != -1) {

    switch (opt) {
    case 't':
      destIP = optarg;
      break;
    case 'd':
      LOG_LEVEL = atoi(optarg);;
      break;
    case ':':
    case '?':
    default:
      std::cout << "useage: " << argv[0] << " -t [target ip] -d [Debug Level]" << std::endl;
      exit(-1);
    }
  }

  if (destIP.empty()) {
    std::cout << "useage: " << argv[0] << " -t [target ip] -d [Debug Level]" << std::endl;
    exit(-1);
  }

  struct sockaddr_in dest_addr;
  memset(&dest_addr, 0, sizeof(dest_addr));
  dest_addr.sin_family = AF_INET; //IPv4 address
  dest_addr.sin_addr.s_addr = inet_addr(destIP.c_str()); //converts IP address into number

  if (dest_addr.sin_addr.s_addr == INADDR_NONE) {
    std::cout << "Invalid target IP address: " << destIP << std::endl;
    exit(-1);
  }

  DEBUG << "Target IP: " << destIP << ENDL;

  const int PACKET_SIZE = 64;
  char sendBuf[PACKET_SIZE];
  char recvBuf[PACKET_SIZE];

  memset(sendBuf, 0, PACKET_SIZE);
  memset(sendBuf + sizeof(struct iphdr) + sizeof(struct icmphdr), 'K',
        PACKET_SIZE - sizeof(struct iphdr) - sizeof(struct icmphdr));
  memset(recvBuf, 'K', PACKET_SIZE);

  DEBUG << "IP header: " << sizeof(struct iphdr)
        << " bytes, ICMP header: " << sizeof(struct icmphdr)
        << " bytes, payload: "
        << PACKET_SIZE - sizeof(struct iphdr) - sizeof(struct icmphdr)
        << " bytes" << ENDL;
  
  //building IP header
  struct iphdr *ip = (struct iphdr *) sendBuf;
  ip->version = 4;                    //IPv4
  ip->ihl = 5;                        //header length (5 words = 20 bytes)
  ip->tos = 0;                        //normal service
  ip->tot_len = htons(PACKET_SIZE);
  ip->id = 0;
  ip->frag_off = 0;                    //no fragmentation or flags
  ip->protocol = IPPROTO_ICMP;
  ip->daddr = dest_addr.sin_addr.s_addr;
  ip->saddr = 0;                       //kernel should fill these in
  ip->check = 0;                       //kernel should fill these in

  DEBUG << "IP version: " << (int) ip->version
        << ", header bytes: " << (int) ip->ihl * 4
        << ", total length: " << ntohs(ip->tot_len)
        << ", protocol: " << (int) ip->protocol << ENDL;

  //building ICMP header
  struct icmphdr *icmp = (struct icmphdr *) (sendBuf + sizeof(struct iphdr));
  icmp->type = ICMP_ECHO;
  icmp->code = 0;                               //0=echo request
  icmp->checksum = 0;
  icmp->un.echo.id = htons(getpid() & 0xFFFF);  //keeps only the lowest 16 bits
  icmp->un.echo.sequence = htons(1);            //starts sequence at 1 - is this correct?
  // icmp->checksum = 0;
  // icmp->checksum = checksum((unsigned short *) icmp, PACKET_SIZE - sizeof(struct iphdr));

  DEBUG << "ICMP type: " << (int) icmp->type
      << ", code: " << (int) icmp->code
      << ", id: " << ntohs(icmp->un.echo.id)
      << ", sequence: " << ntohs(icmp->un.echo.sequence) << ENDL;

  int sendFd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);  //IPv4, raw socket to talk directly to link layer, supply own IP header
  if (sendFd == -1) {
      perror("socket (send)");
      exit(-1);
  }

  int recvFd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP); //raw socket that can read incoming ICMP packets
  if (recvFd == -1) {
      perror("socket (recv)");
      exit(-1);
  }

  DEBUG << "Send socket fd: " << sendFd << ", receive socket fd: " << recvFd << ENDL;

  bool replyReceived = false;
  const int FIRST_TTL = 2;
  const int MAX_TTL = 31;
  int CURRENT_TTL = FIRST_TTL;

  while (CURRENT_TTL <= MAX_TTL && !replyReceived) {
    ip->ttl = CURRENT_TTL;
    icmp->un.echo.sequence = htons(CURRENT_TTL);
    icmp->checksum = 0;
    icmp->checksum = checksum((unsigned short *) icmp, PACKET_SIZE - sizeof(struct iphdr));

    ssize_t sent = sendto(sendFd, sendBuf, PACKET_SIZE, 0,
                        (struct sockaddr *) &dest_addr, sizeof(dest_addr));
    if (sent == -1) {
        perror("sendto");
        exit(-1);
    }
    DEBUG << "Sent " << sent << " bytes with TTL " << (int) ip->ttl << ENDL;

    fd_set readFdSet;
    struct timeval timeout;
    time_t startTime = time(NULL);
    bool doneReading = false;

    while (time(NULL) < startTime + 15 && !doneReading) {
      // Set timeout to 5 seconds.
      timeout.tv_sec = 5;
      timeout.tv_usec = 0;
      // Set the bit in the set corresponding to file descriptor recvFd
      FD_ZERO(&readFdSet);
      FD_SET(recvFd, &readFdSet);
      // Call select()
      DEBUG << "Waiting up to 5 seconds to see if data becomes avalable" << ENDL;
      int selectReturned = select(recvFd + 1, &readFdSet, NULL, NULL, &timeout);
      if (selectReturned < 0) {
        perror("select");
        return -1;
      }
      DEBUG <<"selectReturned = " << selectReturned << ENDL;
      // Confirm that select returned because our FD is set, not because of a timeout.
      if (FD_ISSET(recvFd,&readFdSet)) {
        DEBUG << "Bit #" << recvFd << " is set" << ENDL;
        //ready = true;
        struct sockaddr_in recv_addr;
        socklen_t addr_len = sizeof(recv_addr);
        ssize_t received = recvfrom(recvFd, recvBuf, PACKET_SIZE, 0,
                                    (struct sockaddr *) &recv_addr, &addr_len);
        if (received < 0) {
          perror("recvfrom");
          close(sendFd);
          close(recvFd);
          exit(-1);
        }

        char respondent_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &recv_addr.sin_addr, respondent_ip, INET_ADDRSTRLEN);
        struct iphdr *replyIp = (struct iphdr *) recvBuf;
        struct icmphdr *replyIcmp = (struct icmphdr *) (recvBuf + replyIp->ihl * 4);
        // std::cout << "Received " << received << " bytes from " << respondent_ip
        //           << ", ICMP type " << (int) replyIcmp->type
        //           << ", code " << (int) replyIcmp->code << std::endl;
        // doneReading = true;
        DEBUG << "Received " << received << " bytes from " << respondent_ip
              << ", ICMP type " << (int) replyIcmp->type
              << ", code " << (int) replyIcmp->code << ENDL;

        //if received data is Echo Reply from the destination
        if (replyIcmp->type == ICMP_ECHOREPLY &&
            recv_addr.sin_addr.s_addr == dest_addr.sin_addr.s_addr &&
            replyIcmp->un.echo.id == icmp->un.echo.id) {
          std::cout << "Reached " << respondent_ip << " at TTL " << CURRENT_TTL << std::endl;
          replyReceived = true;
          doneReading = true;
        //if received data is TTL Time Exceeded; TTL
        } else if (replyIcmp->type == ICMP_TIME_EXCEEDED && replyIcmp->code == ICMP_EXC_TTL) {
          std::cout << CURRENT_TTL << ": " << respondent_ip << std::endl;
          doneReading = true;
        }

      }
    }

    if (!doneReading) {
      std::cout << "No response with TTL of " << CURRENT_TTL << std::endl;
    }

    CURRENT_TTL++;
  }

  close(sendFd);
  close(recvFd);
}