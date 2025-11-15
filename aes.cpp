#include <iostream>
#include <cstdint>
#include <iomanip>
using namespace std;
enum AESType {AES128,AES192,AES256};
const uint8_t sBox[256] = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

const uint8_t invSBox[256] = {
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};
const uint32_t rcon[] = {
    //AES-128 from https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf
    0x01000000,0x02000000,0x04000000,0x08000000,0x10000000,
    0x20000000,0x40000000,0x80000000,0x1B000000,0x36000000
};


/*
Section 1 Functions
    ffAdd()
    xtime()
    ffMultiply()
*/

//Needed in order to switch between AES modes for output purposes.
void AESModeVals(AESType mode, int &Nk, int &Nr){
    switch(mode){
        case AES128:
            Nk=4;
            Nr=10;
            break;
        case AES192:
            Nk=6;
            Nr=12;
            break;
        case AES256:
            Nk=8;
            Nr=14;
            break;
    }
}

uint8_t ffAdd(uint8_t x, uint8_t y){
    return x ^ y;
}

uint8_t xtime(uint8_t x){
    /*
        +++++Self interpretation of 4.2.1 Multiplication by x+++++
        - Do a bit shift left.
        - If b7 is 0, then m(x) is reduced, if b7 = 1, then we need to reduce the function
            - XOR w/ 1b          
        Step 1: check to see if overflow occurs. (Most significant bit?)
        Step 2: If no, return x << 1
        Step 2b: If yes, return x << 1 XOR 0x1b ()                                                                                                                                                           
    */
    uint8_t res;
    if(x & 0x80){
        res = (x << 1) ^ 0x1B;
    }
    else{
        res = (x << 1);
    }
    return res;
}

uint8_t ffMultiply(uint8_t x, uint8_t y){
    /*
        +++++Self interpretation of 4.2 Multiplication +++++
        - Step 1: declare a product variable 8 bit type
        - Step 2: Multiplation through addition (for looping) until x = 0
            - Step 2a: Check if                                                                                                                                                    
    */
    uint8_t product = 0;
    while (y > 0){
        //check if LSB of b is 1
        if (y & 1){
            product ^= x;
        }
        x = xtime(x);
        y >>= 1;
    }
    return product;
}
/*
========================Helper Functions========================
*/
void keysOutput(uint8_t* varKey, int lenKey){
    for(int i=0; i<lenKey; i++){
        printf("%02x", varKey[i]);
    }
    printf("\n");
}
void roundOutput(uint8_t x[4][4], const char* step, int round, int Nb){
    printf("round[%2d].%s ", round, step);
    for (int col = 0; col < Nb; col++) { 
        for (int row = 0; row < 4; row++) {
            printf("%02x", x[row][col]);
        }
    }
    printf("\n");
}

void roundKeyOutput(uint32_t w[], int round, bool isInverse, int Nb, int Nr){
    if (!isInverse){
        printf("round[%2d].k_sch ", round);
        for (int i = 0; i < Nb; i++) {
            uint32_t word = w[round*Nb + i];
            printf("%02x%02x%02x%02x",
                   uint8_t(word >> 24),
                   uint8_t(word >> 16),
                   uint8_t(word >> 8),
                   uint8_t(word));
        }
        printf("\n");
    }
    else {
        printf("round[%2d].ik_sch ", round);
        for (int i = 0; i < Nb; i++) {
            uint32_t word = w[(Nr - round)*Nb + i];
            printf("%02x%02x%02x%02x",
                   uint8_t(word >> 24),
                   uint8_t(word >> 16),
                   uint8_t(word >> 8),
                   uint8_t(word));
        }
        printf("\n");
    }
}

/*
========================Key Expansion Functions========================
*/
uint32_t subWord(uint32_t x){
    uint8_t currByte = 0;
    uint32_t res = 0;
    for(int i=0;i<4;i++){
        //extract each byte by shifting right
        currByte = (x >> (24 - (8*i)) & 0xFF);
        res |= uint32_t(sBox[currByte] << (24 - (8*i)));
    }
    return res;
}

uint32_t rotWord(uint32_t x){
    uint8_t workingBytes[4];
    uint32_t res = 0;
    uint8_t tmp = 0;
    workingBytes[0] = (x >> 24) & 0xFF;
    workingBytes[1] = (x >> 16) & 0xFF;
    workingBytes[2] = (x >> 8) & 0xFF;
    workingBytes[3] = x & 0xFF;

    tmp = workingBytes[0];
    workingBytes[0] = workingBytes[1];
    workingBytes[1] = workingBytes[2];
    workingBytes[2] = workingBytes[3];
    workingBytes[3] = tmp;
    res = (uint32_t(workingBytes[0] << 24)|uint32_t(workingBytes[1] << 16)|uint32_t(workingBytes[2] << 8)|uint32_t(workingBytes[3]));
    return res;
}
void keyExpansion(uint8_t x[], uint32_t y[], AESType mode){
    int Nr = 0;
    int Nk = 0;
    int Nb = 4;
    AESModeVals(mode,Nk,Nr);

    uint32_t tmp;
    int i = 0;
    while(i < Nk){
        y[i] = (uint32_t(x[4*i]) << 24) | (uint32_t(x[4*i+1]) << 16) |
               (uint32_t(x[4*i+2]) << 8) | uint32_t(x[4*i+3]);
        i++;
    }
    while(i < Nb*(Nr+1)){
        tmp = y[i-1];
        //cout << "i(dec): " << std::dec << i << endl;
        //cout << "temp: " << std::hex << tmp << endl;
        if(i % Nk == 0){
            uint32_t rotW = rotWord(tmp);
            //cout << "After rotWord(): " << std::hex << rotW << endl;
            uint32_t subW = subWord(rotW);
            //cout << "After subWord(): " << std::hex << subW << endl;
            uint32_t r = rcon[(i/Nk) - 1];
            //cout << "Rcon [i/Nk]: " << std::hex << r << endl;
            tmp = subW ^ r;
            //cout << "After XOR w/ Rcon: " << std::hex << tmp << endl;
        }
        else if (Nk > 6 && i%Nk==4){
            tmp = subWord(tmp);
        }
        //cout << "w[i-Nk] = " << std::hex << y[i-Nk] << endl;
        y[i] = y[i-Nk] ^ tmp;
        //cout << "w[i] = temp XOR w[i-Nk]: " << std::hex << y[i] << endl;
        //cout << endl;
        i++;
    }
}
/*
========================Cipher Functions Functions========================
*/
void subBytes(uint8_t x[4][4]){
    /* 
    The SubBytes() transformation is a non-linear byte substitution that operates independently
    on each byte of the State using a substitution table (S-box)

    => Essentially, we need to iterate through each bit in a block, and substitute by index its corresponding sbox value
    */

    for(int i=0;i<4;i++){
        for(int j=0;j<4;j++){
            x[i][j] = sBox[x[i][j]];
        }
    }
}
void shiftRows(uint8_t x[4][4]){
    /* 
        shiftRows() Function Interpretation
        - Last three rows untouched
        - Row 1: Unchanged
        - Row 2: Shift left 1
        - Row 3: Shift left 2
        - Row 4: Shift left 3
        => s(x) = [
            1,2,3,4,
            5,6,7,8,
            9,10,11,12,
            13,14,15,16
        ]
        => s'(x) = [
            1,2,3,4,
            6,7,8,5,
            11,12,9,10,
            16,13,14,15
        ]
    */
    uint8_t tmp[4][4];
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            tmp[i][j] = x[i][j];
        }
    }
    //Row 2 Permutations
    x[1][0] = tmp[1][1];
    x[1][1] = tmp[1][2];
    x[1][2] = tmp[1][3];
    x[1][3] = tmp[1][0];
    //Row 3 Permutations
    x[2][0] = tmp[2][2];
    x[2][1] = tmp[2][3];
    x[2][2] = tmp[2][0];
    x[2][3] = tmp[2][1];
    //Row 4 Permutations
    x[3][0] = tmp[3][3];
    x[3][1] = tmp[3][0];
    x[3][2] = tmp[3][1];
    x[3][3] = tmp[3][2];
}
void mixColumns(uint8_t x[4][4]){
    /* 
        mixColumns() Function Interpretation
        - Operates on state (x) column by column
        - Matrix Mult. Setup in (5.6)
        - Objective: 
            loop through each column
                - within the loop, conduct calculations for the listed operations in page 18.
    */
    uint8_t row0 = 0;
    uint8_t row1 = 0;
    uint8_t row2 = 0;
    uint8_t row3 = 0;
    for(int i=0;i<4;i++){
        row0 = x[0][i];
        row1 = x[1][i];
        row2 = x[2][i];
        row3 = x[3][i];

        //utilizing ffMultiply, do XOR operations like in page 18.
        x[0][i] = (ffMultiply(2,row0) ^ ffMultiply(3, row1)) ^ row2 ^ row3;
        x[1][i] = row0 ^ (ffMultiply(2,row1) ^ ffMultiply(3, row2)) ^ row3;
        x[2][i] = row0 ^ row1 ^ (ffMultiply(2,row2) ^ ffMultiply(3, row3));
        x[3][i] = ffMultiply(3,row0) ^ row1 ^ row2 ^ ffMultiply(2,row3);
    }
}
void addRoundKey(uint8_t x[4][4], uint32_t y[], int round, AESType mode){
    int Nr = 0;
    int Nk = 0;
    int Nb = 4;
    AESModeVals(mode,Nk,Nr);

    for (int i=0;i<Nb;i++){
        uint32_t w = y[round*Nb + i];
        x[0][i] ^= uint8_t(w>>24);
        x[1][i] ^= uint8_t(w>>16);
        x[2][i] ^= uint8_t(w>>8);
        x[3][i] ^= uint8_t(w);
    }
}
void aesCipher(uint8_t input[16], uint8_t output[16], uint32_t w[], AESType mode){
    int Nr = 0;
    int Nk = 0;
    int Nb = 4;
    AESModeVals(mode,Nk,Nr);
    
    printf("CIPHER (ENCRYPT):");
    printf("\n");

    uint8_t state[4][4];
    for(int i = 0; i < Nb; i++){
        for(int j = 0; j < 4; j++){
            state[j][i] = input[j + 4*i];
        }
    }
    //round 0 outputs
    roundOutput(state,"input",0,Nb);
    roundKeyOutput(w,0,false,Nb,Nr);

    addRoundKey(state, w, 0,mode);

    for(int i=1;i<Nr;i++){
        //start output
        roundOutput(state,"start",i,Nb);
        subBytes(state);
        roundOutput(state,"s_box",i,Nb);
        shiftRows(state);
        roundOutput(state,"s_row",i,Nb);
        mixColumns(state);
        roundOutput(state,"m_col",i,Nb);
        addRoundKey(state,w,i,mode);
        roundKeyOutput(w,i,false,Nb,Nr);
    }
    
    //last round
    roundOutput(state,"start",Nr,Nb);

    subBytes(state);
    roundOutput(state,"s_box",Nr,Nb);

    shiftRows(state);
    roundOutput(state,"s_row",Nr,Nb);

    addRoundKey(state,w,Nr,mode);
    roundKeyOutput(w,Nr,false,Nb,Nr);

    roundOutput(state,"output",Nr,Nb);

    for(int i=0;i<Nb;i++){
        for(int j=0;j<4;j++){
            output[j+4*i] = state[j][i];
        }
    }
    printf("\n");
}
/*
========================Inverse Cipher Functions Functions (Decryption)========================
*/
void invSubBytes(uint8_t x[4][4]){
    for(int i=0;i<4;i++){
        for(int j=0;j<4;j++){
            x[i][j] = invSBox[x[i][j]];
        }
    }
}

void invShiftRows(uint8_t x[4][4]){
    uint8_t tmp[4][4];
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            tmp[i][j] = x[i][j];
        }
    }
    //Row 2 Permutations
    x[1][0] = tmp[1][3];
    x[1][1] = tmp[1][0];
    x[1][2] = tmp[1][1];
    x[1][3] = tmp[1][2];
    //Row 3 Permutations
    x[2][0] = tmp[2][2];
    x[2][1] = tmp[2][3];
    x[2][2] = tmp[2][0];
    x[2][3] = tmp[2][1];
    //Row 4 Permutations
    x[3][0] = tmp[3][1];
    x[3][1] = tmp[3][2];
    x[3][2] = tmp[3][3];
    x[3][3] = tmp[3][0];
}

void invMixColumns(uint8_t x[4][4]){
    uint8_t row0 = 0;
    uint8_t row1 = 0;
    uint8_t row2 = 0;
    uint8_t row3 = 0;
    for(int i=0;i<4;i++){
        row0 = x[0][i];
        row1 = x[1][i];
        row2 = x[2][i];
        row3 = x[3][i];

        //utilizing ffMultiply, do XOR operations like in page 18.
        x[0][i] = ffMultiply(0x0e, row0) ^ ffMultiply(0x0b, row1) ^ ffMultiply(0x0d, row2) ^ ffMultiply(0x09, row3);
        x[1][i] = ffMultiply(0x09, row0) ^ ffMultiply(0x0e, row1) ^ ffMultiply(0x0b, row2) ^ ffMultiply(0x0d, row3);
        x[2][i] = ffMultiply(0x0d, row0) ^ ffMultiply(0x09, row1) ^ ffMultiply(0x0e, row2) ^ ffMultiply(0x0b, row3);
        x[3][i] = ffMultiply(0x0b, row0) ^ ffMultiply(0x0d, row1) ^ ffMultiply(0x09, row2) ^ ffMultiply(0x0e, row3);
    }
}

void aesInvCipher(uint8_t input[16], uint8_t output[16], uint32_t w[], AESType mode){
    int Nr = 0;
    int Nk = 0;
    int Nb = 4;
    AESModeVals(mode,Nk,Nr);
    
    printf("INVERSE CIPHER (DECRYPT):");
    printf("\n");

    uint8_t state[4][4];
    for(int i = 0; i < Nb; i++){
        for(int j = 0; j < 4; j++){
            state[j][i] = input[j + 4*i];
        }
    }
    //round 0 outputs
    roundOutput(state,"iinput",0,Nb);
    roundKeyOutput(w,0,true,Nb,Nr);

    addRoundKey(state, w, Nr,mode);

    for(int i = Nr-1;i>0;i--){
        //start output
        roundOutput(state,"istart",Nr-i,Nb);

        invShiftRows(state);
        roundOutput(state,"is_row",Nr-i,Nb);

        invSubBytes(state);
        roundOutput(state,"is_box",Nr-i,Nb);
        
        addRoundKey(state,w, i,mode);
        roundKeyOutput(w,Nr-i,true,Nb,Nr);
        roundOutput(state,"ik_add",Nr-i,Nb);

        
        invMixColumns(state);

    }
    roundOutput(state,"istart",Nr,Nb);
    invShiftRows(state);
    roundOutput(state,"is_row",Nr,Nb);
    invSubBytes(state);
    roundOutput(state,"is_box",Nr,Nb);

    addRoundKey(state,w,0,mode);
    roundKeyOutput(w,Nr,true,Nb,Nr);
    roundOutput(state,"ioutput",Nr,Nb);
    
    for(int i=0;i<Nb;i++){
        for(int j=0;j<4;j++){
            output[j+4*i] = state[j][i];
        }
    }
}

int main(){
    
    uint8_t plaintext[16] = {
        0x00,0x11,0x22,0x33,
        0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,
        0xcc,0xdd,0xee,0xff
    };
    uint8_t key128[16] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f
    };
    uint8_t key192[24] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,
        0x14,0x15,0x16,0x17
    };
    uint8_t key256[32] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,
        0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,
        0x1c,0x1d,0x1e,0x1f
    };

    uint32_t w[60];

    uint8_t ciphertext[16];
    uint8_t decrypted[16];

    printf("C.1 AES-128 (Nk=4, Nr=10)\n\n");
    printf("PLAINTEXT: ");
    keysOutput(plaintext,16);
    printf("KEY: ");
    keysOutput(key128,16);
    printf("\n");

    keyExpansion(key128, w, AES128); 
    aesCipher(plaintext, ciphertext, w, AES128); 
    aesInvCipher(ciphertext, decrypted, w, AES128);

    printf("\n");
    printf("C.2 AES-192 (Nk=6, Nr=12)\n\n");
    printf("PLAINTEXT: ");
    keysOutput(plaintext,16);

    printf("KEY: ");
    keysOutput(key192,24);
    printf("\n");
    keyExpansion(key192, w, AES192); 
    aesCipher(plaintext, ciphertext, w, AES192); 
    aesInvCipher(ciphertext, decrypted, w, AES192);

    printf("\n");
    printf("C.3 AES-256 (Nk=8, Nr=14)\n\n");
    printf("PLAINTEXT: ");
    keysOutput(plaintext,16);

    printf("KEY: ");
    keysOutput(key256,32);
    printf("\n");

    keyExpansion(key256, w, AES256); 
    aesCipher(plaintext, ciphertext, w, AES256); 
    aesInvCipher(ciphertext, decrypted, w, AES256);
    return 0;
}
