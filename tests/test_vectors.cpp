#include "velnorith_v0836.h"
#include "velnorith_v0835.h"
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using Header=std::array<uint8_t,80>;
using Hash=std::array<uint8_t,32>;
static std::string hex(const Hash& a) {
 static const char* chars="0123456789abcdef";
 std::string s; s.reserve(64);
 for(auto x:a){s+=chars[x>>4];s+=chars[x&15];}
 return s;
}
static void check(bool b, const char* error){ if(!b){std::cerr<<"FAIL: "<<error<<"\n";std::exit(1);} }
static Hash do_hash(const Header& h, unsigned mem) {
 Hash hash{};
 check(velnorith_v0836_hash80(h.data(),mem,hash.data())==0,"hash returned error");
 return hash;
}
int main(){
 Header h{};
 std::array<uint8_t,32> prev{}, merkle{};
 for(unsigned i=0;i<32;i++){prev[i]=static_cast<uint8_t>(i);merkle[i]=static_cast<uint8_t>(i+32);}
 const uint32_t mems[]={8,16};
 const uint32_t nonces[]={0,1,0x10203040,1234567};
 const char* vectors[2][4]={
  {"e2075deeb6cb94b6761fc4cf8edc4959aa47cdbdd1c9c94c4cf98792ccd4dc22",
   "720c53946a258484f02a8fbfd81f1af5c631c2aae303e5c8afd0cd49fd5c2740",
   "d7295e70fd54ed0961d8de7f4232c6eed61419ec20fc1d7752607e1505f0d053",
   "d9b4e42ec645bec91be11a1eb7484aa6dfe824a61fdaa56fb454975738314789"},
  {"dba8b7b4e5390751d295d059650dcd9030571a1632c01faa774ae6659cf84033",
   "93fb3b1aa2a207b9782f8e06190ed0351e9b714c41cce9ffc6e7b48d6f769675",
   "97c68718d8f2bff9d253bed2842f9ed82a5cff5c5a6a84a52cc8b9ea52780fae",
   "71909982d56f853fcf5bd75adca3d62e6bf2bd455a8e321d8a4dd6d6c6e66f47"}};
 for(unsigned mi=0;mi<2;mi++){
  for(unsigned i=0;i<4;i++){
   check(velnorith_v0836_pack(0x20000000,prev.data(),merkle.data(),0x671db480,0x207fffff,nonces[i],h.data())==0,"serialize");
   Hash a=do_hash(h,mems[mi]);
   check(hex(a)==vectors[mi][i],"v0.8.42 golden hash mismatch");
   check(a==do_hash(h,mems[mi]),"determinism");
   if(i==2){
    check(h[76]==0x40 && h[77]==0x30 && h[78]==0x20 && h[79]==0x10,"nonce endianness");
    std::array<Hash,6> concurrent{};
    std::vector<std::thread> threads;
    for(auto& output:concurrent) threads.emplace_back([&h,&output,mi,&mems](){output=do_hash(h,mems[mi]);});
    for(auto& t:threads)t.join();
    for(auto& output:concurrent)check(output==a,"concurrency mismatch");
    const int verify=velnorith_v0836_verify(h.data(),mems[mi]);
    check(verify==(mi==0?1:0),"lab nBits target check");
   }
  }
 }
 // Verify native API directly on bytes(range(80)) from V0.8.35.
 Header sample{};for(unsigned i=0;i<80;i++)sample[i]=static_cast<uint8_t>(i);
 const char* known[]={"0fa3f81bba8475da707c03c7065f5dbd97aeb7f25ed7bcd8c189b77f84869044",
                    "f837b807aceddbfce3dec0826de1032a74853d830000c45491ccb7bee8b5b7a6"};
 for(unsigned i=0;i<2;i++){
  Hash h{};
  check(velnorith_v0835_hash(sample.data(),80,mems[i],h.data())==0,"v0835 API");
  check(hex(h)==known[i],"v0835 golden");
 }
 uint8_t target[32]{};
 check(velnorith_v0836_target(0x207fffff,target)==0,"compact target valid");
 check(velnorith_v0836_target(0x23010000,target)<0,"compact target overflow");
 check(velnorith_v0836_target(0x1d80ffff,target)<0,"compact target sign");
 check(velnorith_v0836_hash80(nullptr,8,nullptr)<0,"null pointers");
 check(velnorith_v0835_hash(nullptr,1,8,nullptr)<0,"invalid api pointers");
 std::cout << "PASS: V0.8.35 input vectors; 8/8 V0.8.42 vectors; concurrent hash; compact targets\n";
 return 0;
}
