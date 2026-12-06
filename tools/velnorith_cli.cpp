#include "velnorith_v0836.h"
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>

namespace {
using Header = std::array<std::uint8_t,80>;
using Hash = std::array<std::uint8_t,32>;
int nibble(char ch) {
 if(ch>='0'&&ch<='9') return ch-'0';
 if(ch>='a'&&ch<='f') return ch-'a'+10;
 if(ch>='A'&&ch<='F') return ch-'A'+10;
 return -1;
}
bool decode(const std::string& hex, Header& dst) {
 if(hex.size()!=160) return false;
 for(std::size_t i=0;i<80;i++) {
  int x=nibble(hex[i*2]),y=nibble(hex[i*2+1]);
  if(x<0||y<0) return false;
  dst[i]=static_cast<std::uint8_t>((x<<4)|y);
 }
 return true;
}
void print_hex(const Hash& bytes) {
 for(auto b:bytes) std::printf("%02x",static_cast<unsigned>(b));
 std::puts("");
}
void usage(const char* executable) {
 std::cerr << "VELNORITH v0.8.44.2 LAB (core v0.8.22 / API v0.8.36)\n"
           << "Use:\n " << executable << " hash <8|16> <80-byte-header-hex>\n "
           << executable << " verify <8|16> <80-byte-header-hex>\n "
           << executable << " example\n";
}
}
int main(int argc,char** argv) {
 if(argc==2 && std::strcmp(argv[1],"example")==0) {
  Header h{};
  std::array<std::uint8_t,32> prev{},merkle{};
  for(std::size_t i=0;i<32;i++) {prev[i]=static_cast<uint8_t>(i); merkle[i]=static_cast<uint8_t>(i+32);}
  if(velnorith_v0836_pack(0x20000000,prev.data(),merkle.data(),0x671db480,0x207fffff,0x10203040,h.data())) return 1;
  for(unsigned mib: {8u,16u}) {
   Hash result{};
   if(velnorith_v0836_hash80(h.data(),mib,result.data())) return 2;
   std::cout << mib << " MiB raw hash: "; print_hex(result);
  }
  return 0;
 }
 if(argc!=4 || (std::strcmp(argv[1],"hash")!=0 && std::strcmp(argv[1],"verify")!=0)) { usage(argv[0]); return 2; }
 unsigned mib{};
 try {std::size_t read{}; mib=static_cast<unsigned>(std::stoul(argv[2],&read)); if(read!=std::strlen(argv[2])) throw 1;} catch(...) {usage(argv[0]); return 2;}
 if(mib!=8 && mib!=16) {usage(argv[0]);return 2;}
 Header header{};
 if(!decode(argv[3],header)) {std::cerr << "Invalid header: expected exactly 160 hex characters\n";return 2;}
 if(std::strcmp(argv[1],"verify")==0) {
  const int result=velnorith_v0836_verify(header.data(),mib);
  if(result==1) std::cout<<"LAB target met\n";
  else if(result==0) std::cout<<"LAB target not met\n";
  else std::cerr<<"LAB verification failed: "<<result<<"\n";
  return result==1?0:1;
 }
 Hash result{};
 const int rc=velnorith_v0836_hash80(header.data(),mib,result.data());
 if(rc) {std::cerr << "hash failed: " << rc << "\n";return 1;}
 print_hex(result);
 return 0;
}
