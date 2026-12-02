#include <iostream>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <chrono>   
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <cstdint> // Necesario para uint64_t
#include <openssl/sha.h> // Para SHA-256 (Etapa 3 pendiente)
#include <sstream>
#include <cstdio>
#include <cstdlib>

using namespace std;

class Detector
{
public:
    string abrirArchivo() // Metodo para abrir el archivo y obtener la ruta
    {
        string ruta;
        cout << "Ingresa tu ruta: " << endl;
        if (!getline(cin, ruta))
        {
            return "";
        }

        if (ruta.size() >= 2 && ruta.front() == '"' && ruta.back() == '"')
        {
            ruta = ruta.substr(1, ruta.size() - 2);
        }

        return ruta;
    }

    bool existeCarpeta(const filesystem::path& carpeta, error_code& ec)
    {
        ec.clear();
        if (!filesystem::exists(carpeta, ec) || ec)
        {
            return false;
        }
        if (!filesystem::is_directory(carpeta, ec) || ec)
        {
            return false;
        }
        return true;
    }

    // Nota: Recuerda ajustar a .jpg / .jpeg segun los requerimientos del documento
    bool esTXTYPNG(const filesystem::path& archivo) 
    {
        string extension = archivo.extension().string();
        transform(extension.begin(), extension.end(), extension.begin(), [](unsigned char caracter)
        {
            return static_cast<char>(tolower(caracter));
        });

        return extension == ".txt" || extension == ".png";
    }

    void mostrarMetaDatos(const filesystem::path& archivo)
    {
        cout << "Archivo: " << archivo.filename() << endl;
        cout << "Ruta: " << archivo << endl;

        if(archivo.extension().empty())
        {
            cout << "Extension: " << endl;
        } else
        {
            cout << "Extension: " << archivo.extension() << endl;
        }

        error_code ec;
        auto tamano = filesystem::file_size(archivo, ec);

        if(ec)
        {
            cout << "No se pudo obtener el tamano: " << ec.message() << endl;
        } else
        {
            cout << "Tamano: " << tamano << " bytes" << endl;
        }

        auto modificacion = filesystem::last_write_time(archivo, ec);

        if(ec)
        {
            cout << "Sin fecha: " << ec.message() << endl;
        } else 
        {
            auto horaSistema = chrono::time_point_cast<chrono::system_clock::duration>(
                modificacion - filesystem::file_time_type::clock::now() + chrono::system_clock::now()
            );
            time_t hora = chrono::system_clock::to_time_t(horaSistema);
            tm* fechalocal = localtime(&hora);

            if(fechalocal)
            {
                cout << "Ultima modificacion: " << put_time(fechalocal, "%Y-%m-%d %H:%M:%S") << endl;
            }
        }
        cout << endl;
    }

    // ETAPA 2: Hash rapido (Algoritmo FNV-1 de 64 bits)
    bool calcularHashParcial(const filesystem::path& archivo, uint64_t& hashOut)
    {
        constexpr size_t LIMITE_64KB = 65536; //Crear una constante para limitar la lectura a 64 KB
        char buffer[LIMITE_64KB];   //Areglo para Reservar memoria para leer hasta 64 KB del archivo

        ifstream flujo(archivo, ios::binary); //Abrir el archivo en modo binario para leerlo

        if (!flujo.is_open())
        {
            return false; // Error al abrir (permisos, archivo en uso, etc.)
        }

        // Lee hasta 64 KB
        flujo.read(buffer, LIMITE_64KB); //Obtiene los bytes hasta 64 KB del archivo y lo guarda en el buffer

        streamsize bytesLeidos = flujo.gcount(); //Guardar la cantidad de bytes leidos por la funcion gcount y la guarda en bytesLeidos

        // Constantes estandar FNV-1 de 64 bits peligro no tocar asi dice el algoritmo
        uint64_t hash = 14695981039346656037ULL;
        const uint64_t primoFNV = 1099511628211ULL;

        for (streamsize i = 0; i < bytesLeidos; ++i)
        {
            hash = (hash * primoFNV) ^ static_cast<unsigned char>(buffer[i]); 
        }

        hashOut = hash;
        return true;
    }

    int deduplicarHastaEtapa3(const filesystem::path rutas[], char outputBuffer[65])
    {
       FILE *file = fopen(rutas[0].string().c_str(), "rb");
       if(!file)
       {
            return -1;
       }
       unsigned char hash[SHA256_DIGEST_LENGTH];
       SHA256_CTX sha256;
       SHA256_Init(&sha256);
       const int bufferSize = 32768;
       unsigned char *buffer = (unsigned char*)malloc(bufferSize);
       if(!buffer)
       {
            fclose(file);
            return -1;
       }

       int bytesRead;
       while((bytesRead = fread(buffer, 1, bufferSize, file)) > 0)
       {
            SHA256_Update(&sha256, buffer, bytesRead);
       }

       SHA256_Final(hash, &sha256);
       for(int i = 0; i < SHA256_DIGEST_LENGTH; i++)
       {
            sprintf(outputBuffer + (i * 2), "%02x", hash[i]);
       }

       outputBuffer[64] = 0; // Null-terminator
       free(buffer);
        fclose(file);
        return 0;
    }

    // ETAPA 1: Agrupar por tamaño de archivo -> ETAPA 2: Hash rápido/parcial en grupos > 1 archivo
    void deduplicarHastaEtapa2(const filesystem::path rutas[], const uintmax_t tamanos[], size_t cantidad, char outputBuffer[65])
    {
        bool encontroCandidatos = false; //Variable que indica si se encontro un grupo de archivos con el mismo tamano
        uint64_t hashesParciales[1000] = {0}; // Guarda el hash parcial de cada indice
        bool hashCalculado[1000] = {false};   // Evita recalcular el hash del mismo archivo

        cout << "=== RESULTADOS ETAPA 1 (TAMANO) Y ETAPA 2 (HASH PARCIAL 64 KB) ===" << endl << endl;

        //Etapa 1: Agrupar por tamano

        for (size_t i = 0; i < cantidad; i++)//Ciclo que recorre todos los archivos encontrados
        {
            bool tamanoYaProcesado = false;//Variable que indica si el tamano del archivo ya se encontro en un grupo anterior

            for (size_t j = 0; j < i; j++) //Ciclo que recorre los archivos anteriores al actual para verificar si ya se encontro un grupo con el mismo tamano
            {
                if (tamanos[j] == tamanos[i])//Si el tamano del archivo actual es igual al tamano de un archivo anterior, indica que ya se encontro un grupo con ese tamano
                {
                    tamanoYaProcesado = true;
                    break;
                }
            }
            if (tamanoYaProcesado) continue;//Si ya se encontro un grupo con el mismo tamano, continua con el siguiente archivo

            // Contar cuantos archivos tienen este mismo tamano
            size_t coincidenciasTamano = 0;//Variable que cuenta cuantas veces se encontro el mismo tamano en los archivos

            for (size_t j = 0; j < cantidad; j++)//Ciclo que recorre todos los archivos para contar cuantas veces se encontro el mismo tamano
            {
                if (tamanos[j] == tamanos[i]) //Se compara el tamano del archivo actual con el tamano de todos los archivos y si son iguales, se suma a las coincidencias
                {
                    coincidenciasTamano++;
                }
            }

            // Si el grupo tiene 1 solo archivo, se descarta (Etapa 1)

            if (coincidenciasTamano < 2) continue;//Si las coincidencias son menores a 2, significa que no hay un grupo de archivos con el mismo tamano y continua con el siguiente archivo



            // Etapa 2: Calcular Hash Parcial solo a los archivos de este grupo
            for (size_t j = 0; j < cantidad; j++) //Ciclo que recorre todos los archivos para calcular el hash parcial de los archivos con el mismo tamano
            {
                if (tamanos[j] == tamanos[i] && !hashCalculado[j]) //Si el tamano del archivo actual es igual al tamano del grupo y no se ha calculado el hash parcial, se calcula el hash parcial
                {
                    uint64_t h = 0;
                    if (calcularHashParcial(rutas[j], h)) //Si se pudo calcular el hash parcial, se guarda en el arreglo de hashesParciales y se marca como calculado
                    {
                        hashesParciales[j] = h; // Guardar el hash parcial calculado
                        hashCalculado[j] = true; // Marcar que se calculo el hash parcial para este archivo
                    }
                    else
                    {
                        cout << "[Aviso] No se pudo leer para hash parcial: " << rutas[j] << endl; //Aviso si no se pudo leer el archivo para calcular el hash parcial
                    }
                }
            }

            // Sub-agrupar por Hash Parcial dentro de este mismo tamano
            for (size_t j = 0; j < cantidad; j++)
            {
                if (tamanos[j] != tamanos[i] || !hashCalculado[j]) continue;

                // Verificar si este hash parcial ya fue mostrado para este tamano
                bool hashYaProcesado = false;
                for (size_t k = 0; k < j; k++)
                {
                    if (tamanos[k] == tamanos[i] && hashCalculado[k] && hashesParciales[k] == hashesParciales[j])
                    {
                        hashYaProcesado = true;
                        break;
                    }
                }
                if (hashYaProcesado) continue;

                // Contar cuantos archivos comparten tamano Y hash parcial
                size_t coincidenciasHash = 0; //Variable que cuenta cuantas veces se encontro el mismo hash parcial en los archivos con el mismo tamano

                for (size_t k = 0; k < cantidad; k++)
                {
                    if (tamanos[k] == tamanos[i] && hashCalculado[k] && hashesParciales[k] == hashesParciales[j]) //Se compara el tamano y el hash parcial del archivo actual con los archivos del grupo y si son iguales, se suma a las coincidencias
                    {
                        coincidenciasHash++;
                    }
                }

                // Si solo 1 archivo tiene ese hash parcial, se descarta
                if (coincidenciasHash < 2) continue;

                // Si hay 2 o mas, son CANDIDATOS FINALES listos para la Etapa 3 (SHA-256)
                encontroCandidatos = true;
                cout << "Candidatos (Tamano: " << tamanos[i] << " bytes | Hash Parcial: " 
                     << hex << uppercase << hashesParciales[j] << dec << "):" << endl;

                for (size_t k = 0; k < cantidad; k++)//Ciclo que recorre todos los archivos para mostrar los archivos con el mismo tamano
                {
                    if (tamanos[k] == tamanos[i] && hashCalculado[k] && hashesParciales[k] == hashesParciales[j])
                    {
                        cout << "  -> " << rutas[k] << endl;
                    }
                }
                deduplicarHastaEtapa3(rutas, outputBuffer); // Llamada a la función para calcular el hash completo (SHA-256) de los candidatos
                cout << endl;
            }
        }

        if (!encontroCandidatos)//Si no se encontro ningun grupo de archivos con el mismo tamano
        {
            cout << "No se encontraron candidatos duplicados tras aplicar el Hash Parcial." << endl;
        }
    }

    void explorarArchivos(const filesystem::path& carpeta, filesystem::path rutas[], uintmax_t tamanos[], size_t& cantidad, size_t capacidad)
    {
        error_code ec;
        filesystem::directory_iterator it(carpeta, ec);
        filesystem::directory_iterator fin;

        if(ec)
        {
            cout << "No se puede leer la carpeta " << carpeta << ": " << ec.message() << endl;
            return;
        }

        while(it != fin)
        {
            const filesystem::directory_entry& entrada = *it;
            error_code ec2;
            const filesystem::file_status estado = entrada.symlink_status(ec2);

            if(ec2)
            {
                cout << "No se puede consultar " << entrada.path() << ": " << ec2.message() << endl;
            } else if(filesystem::is_directory(estado))
            {
                explorarArchivos(entrada.path(), rutas, tamanos, cantidad, capacidad);

            } else if(filesystem::is_regular_file(estado))
            {
                if(esTXTYPNG(entrada.path()))
                {
                    error_code errorTamano;
                    uintmax_t tamano = filesystem::file_size(entrada.path(), errorTamano);
                    if(errorTamano)
                    {
                        cout << "No se pudo obtener el tamano de " << entrada.path() << ": " << errorTamano.message()<< endl;
                    } else if(cantidad >= capacidad)
                    {
                        cout << "Se alcanzo el limite de archivos guardados" << endl;
                    } else
                    {
                        rutas[cantidad] = entrada.path();
                        tamanos[cantidad] = tamano;
                        cantidad++;
                        mostrarMetaDatos(entrada.path());
                    }
                }
            }

            it.increment(ec);
            if(ec)
            {
                cout << "Error en la carpeta en " << carpeta << ": " << ec.message() << endl;
                return;
            }
        }
    }
};

int main(int argc, char** argv)
{
    constexpr size_t capacidad = 1000;
    filesystem::path rutas[capacidad];
    uintmax_t tamanos[capacidad];
    size_t cantidad = 0;
    Detector detector;
    char hashCompleto[65] = {};
    string entrada = detector.abrirArchivo();

    if (entrada.empty())
    {
        cout << "Ruta vacia" << endl;
        return 1;
    }

    error_code ec;
    filesystem::path carpeta(entrada);

    if (!detector.existeCarpeta(carpeta, ec))
    {
        cout << "La ruta no es una carpeta valida o no existe" << endl;
        return 1;
    }

    cout << "Carpeta valida: " << carpeta << endl;
    cout << endl;
    detector.explorarArchivos(carpeta, rutas, tamanos, cantidad, capacidad);;
    
    cout << "\nTotal de archivos filtrados encontrados: " << cantidad << endl << endl;
    
    // Ejecuta Etapa 1 y Etapa 2 (Etapa 3 pendiente)
    detector.deduplicarHastaEtapa2(rutas, tamanos, cantidad, hashCompleto); // Se pasa un buffer para el hash completo

}