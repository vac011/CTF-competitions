#include <iostream>
#include <vector>

using namespace std;

struct Node {
    unsigned long cnt;
    vector<char> file_data;
};

int main() {
    Node* node = new Node();
    node->cnt = 1;
    node->file_data = {'a', 'b', 'c', 'd', 'e'};
    cout << "Node count: " << node->cnt << endl;
    void* ptr1 = &node->file_data;
    cout << "First 8 bytes of the vector: 0x" << hex << (*(long long*)ptr1) << endl;
    cout << "Second 8 bytes of the vector: 0x" << hex << *((long long*)ptr1 + 1) << endl;
    cout << "Third 8 bytes of the vector: 0x" << hex << *((long long*)ptr1 + 2) << endl;
    cout << "Fourth 8 bytes of the vector: 0x" << hex << *((long long*)ptr1 + 3) << endl;
    delete node;
    return 0;
}